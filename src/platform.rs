//! Firmware detection and read-only adapters beyond Asuswrt-Merlin.
//!
//! Only Asuswrt-Merlin 388 in AP mode is qualified. Every other platform here is
//! implemented from public documentation and untested on hardware: surveys
//! report `qualified: false`, and nothing outside Merlin may stage a write.
use crate::{kernel, Result};
use serde_json::{json, Value};
use std::{fs, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Merlin,
    Asuswrt,
    OpenWrt,
    DdWrt,
    PfSense,
    FreeBsd,
    Linux,
}

impl Platform {
    pub fn id(self) -> &'static str {
        match self {
            Platform::Merlin => "asuswrt-merlin",
            Platform::Asuswrt => "asuswrt",
            Platform::OpenWrt => "openwrt",
            Platform::DdWrt => "dd-wrt",
            Platform::PfSense => "pfsense",
            Platform::FreeBsd => "freebsd",
            Platform::Linux => "linux",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Platform::Merlin => "Asuswrt-Merlin",
            Platform::Asuswrt => "stock Asuswrt",
            Platform::OpenWrt => "OpenWrt",
            Platform::DdWrt => "DD-WRT",
            Platform::PfSense => "pfSense",
            Platform::FreeBsd => "FreeBSD",
            Platform::Linux => "Linux",
        }
    }
}

/// Reads one NVRAM key, or None on firmware without NVRAM.
pub fn nvram(key: &str) -> Option<String> {
    let tool = kernel::tool("nvram").ok()?;
    let out = kernel::command(&tool, &["get", key]).ok()?;
    (out.len() <= 4096).then(|| out.trim_end().to_owned())
}

/// Identifies the firmware from fixed marker files and NVRAM keys. `root` is
/// `/` except in tests.
pub fn detect_in(
    root: &Path,
    freebsd: bool,
    mut nvram: impl FnMut(&str) -> Option<String>,
) -> Platform {
    let has = |path: &str| root.join(path).exists();
    if freebsd {
        let pfsense = fs::read_to_string(root.join("etc/platform"))
            .is_ok_and(|text| text.trim().eq_ignore_ascii_case("pfsense"));
        return if pfsense {
            Platform::PfSense
        } else {
            Platform::FreeBsd
        };
    }
    if has("etc/openwrt_release") {
        return Platform::OpenWrt;
    }
    let mut set = |key: &str| nvram(key).is_some_and(|value| !value.trim().is_empty());
    if set("DD_BOARD") {
        return Platform::DdWrt;
    }
    if set("productid") && set("firmver") {
        // Merlin ships the addon helper and tags its NVRAM.
        let merlin = has("usr/sbin/helper.sh")
            || nvram("3rd-party").is_some_and(|value| value.trim() == "merlin");
        return if merlin {
            Platform::Merlin
        } else {
            Platform::Asuswrt
        };
    }
    Platform::Linux
}

pub fn detect() -> Platform {
    detect_in(Path::new("/"), cfg!(target_os = "freebsd"), nvram)
}

// ---- nl80211 (`iw`): OpenWrt, DD-WRT on Atheros/MediaTek, other Linux ----

/// One wireless interface from `iw dev`.
#[derive(Debug, PartialEq, Eq)]
pub struct WirelessInterface {
    pub phy: String,
    pub name: String,
    pub kind: Option<String>,
    pub ssid: Option<String>,
}

pub fn parse_iw_dev(output: &str) -> Vec<WirelessInterface> {
    let mut phy = String::new();
    let mut interfaces: Vec<WirelessInterface> = Vec::new();
    for line in output.lines() {
        let text = line.trim();
        if let Some(index) = text.strip_prefix("phy#") {
            phy = format!("phy{index}");
        } else if let Some(name) = text.strip_prefix("Interface ") {
            interfaces.push(WirelessInterface {
                phy: phy.clone(),
                name: name.trim().to_owned(),
                kind: None,
                ssid: None,
            });
        } else if let Some(current) = interfaces.last_mut() {
            if let Some(kind) = text.strip_prefix("type ") {
                current.kind = Some(kind.trim().to_owned());
            } else if let Some(ssid) = text.strip_prefix("ssid ") {
                current.ssid = Some(ssid.to_owned());
            }
        }
    }
    interfaces
}

fn is_mac(text: &str) -> bool {
    text.len() == 17
        && text
            .split(':')
            .all(|octet| octet.len() == 2 && octet.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// MACs from `iw dev IF station dump` ("Station aa:bb:... (on IF)").
pub fn parse_station_dump(output: &str) -> Result<Vec<String>> {
    let mut clients = Vec::new();
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix("Station ") {
            let mac = rest.split_whitespace().next().unwrap_or_default();
            if !is_mac(mac) {
                return Err("invalid station MAC".into());
            }
            let mac = mac.to_ascii_lowercase();
            if !clients.contains(&mac) {
                clients.push(mac);
            }
        }
    }
    Ok(clients)
}

fn nl80211(mut query: impl FnMut(&[&str]) -> Result<String>) -> (Vec<String>, Vec<Value>, Value) {
    let Ok(listing) = query(&["dev"]) else {
        return (
            Vec::new(),
            Vec::new(),
            json!({"api":1,"complete":false,"interfaces":[],"clients":[]}),
        );
    };
    let interfaces = parse_iw_dev(&listing);
    let mut radios: Vec<String> = interfaces.iter().map(|i| i.phy.clone()).collect();
    radios.sort();
    radios.dedup();
    let access_points: Vec<&WirelessInterface> = interfaces
        .iter()
        .filter(|i| i.kind.as_deref() == Some("AP"))
        .collect();
    let slots = access_points
        .iter()
        .map(|i| json!({"slot":i.name,"interface":i.name,"ssid":i.ssid,"enabled":true,"authentication":null}))
        .collect();
    let mut complete = true;
    let mut observed = Vec::new();
    let mut clients = Vec::new();
    for interface in &access_points {
        let stations = query(&["dev", &interface.name, "station", "dump"])
            .and_then(|out| parse_station_dump(&out));
        observed.push(json!({"interface":interface.name,"associationAvailable":stations.is_ok(),"apIsolate":null}));
        match stations {
            Ok(macs) => clients.extend(
                macs.into_iter()
                    .map(|mac| json!({"mac":mac,"interface":interface.name,"vlan":null})),
            ),
            Err(_) => complete = false,
        }
    }
    let wireless = json!({"api":1,"complete":complete && !observed.is_empty(),"interfaces":observed,"clients":clients});
    (radios, slots, wireless)
}

fn iw(args: &[&str]) -> Result<String> {
    kernel::command(&kernel::tool("iw")?, args)
}

/// Identity from `ubus call system board`.
pub fn openwrt_identity(board: &str) -> Result<Value> {
    let board: Value = serde_json::from_str(board)?;
    let text = |value: &Value| {
        value
            .as_str()
            .map(|s| s.chars().take(128).collect::<String>())
    };
    Ok(json!({
        "model": text(&board["model"]).or_else(|| text(&board["board_name"])),
        "revision": text(&board["release"]["revision"]),
        "firmwareBuild": text(&board["release"]["version"]),
    }))
}

fn first_line(path: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.lines().next()?.trim().trim_matches(char::from(0));
    (!line.is_empty()).then(|| line.chars().take(128).collect())
}

fn os_release() -> Option<String> {
    let text = fs::read_to_string("/etc/os-release").ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))
        .map(|value| value.trim_matches('"').chars().take(128).collect())
}

/// Linux without Asus NVRAM: OpenWrt, DD-WRT (identity from NVRAM, wireless
/// from `iw`, or Broadcom `wl` via the caller) and generic Linux.
pub fn linux_survey(platform: Platform, nvram: impl Fn(&str) -> Option<String>) -> Result<Value> {
    let mut observed = match platform {
        Platform::OpenWrt => {
            let board = kernel::command(&kernel::tool("ubus")?, &["call", "system", "board"])?;
            openwrt_identity(&board)?
        }
        Platform::DdWrt => json!({
            "model": nvram("DD_BOARD"),
            "revision": nvram("os_version"),
            "firmwareBuild": nvram("os_version"),
            "mode": nvram("wl0_mode").filter(|mode| !mode.is_empty()),
        }),
        _ => json!({
            "model": first_line("/proc/device-tree/model").or_else(|| first_line("/sys/class/dmi/id/product_name")),
            "revision": null,
            "firmwareBuild": os_release(),
        }),
    };
    let (radios, slots, wireless) = nl80211(iw);
    observed["radios"] = json!(radios);
    observed["ssidSlots"] = json!(slots);
    observed["wirelessClients"] = wireless;
    Ok(observed)
}

/// Bridge members that carry the LAN: `br-lan` on OpenWrt, else the bridge
/// with the most members.
pub fn lan_members(topology: &Value) -> Vec<Value> {
    let bridges = topology["bridges"].as_array().cloned().unwrap_or_default();
    let named = bridges
        .iter()
        .find(|b| b["name"] == "br-lan" || b["name"] == "br0");
    let largest = bridges
        .iter()
        .max_by_key(|b| b["members"].as_array().map_or(0, Vec::len));
    named
        .or(largest)
        .and_then(|b| b["members"].as_array().cloned())
        .unwrap_or_default()
}

// ---- FreeBSD and pfSense: ifconfig(8) ----

/// Links, bridges, VLANs and wireless interfaces from `ifconfig -a`.
pub fn parse_ifconfig(output: &str) -> Value {
    let mut links: Vec<Value> = Vec::new();
    let mut bridges: Vec<Value> = Vec::new();
    let mut vlans: Vec<Value> = Vec::new();
    let mut wireless: Vec<Value> = Vec::new();
    let mut current = String::new();
    for line in output.lines() {
        if !line.starts_with(char::is_whitespace) {
            if let Some((name, _)) = line.split_once(": flags=") {
                current = name.to_owned();
                links.push(json!({"name":current,"master":null,"carrier":null}));
            }
            continue;
        }
        let text = line.trim();
        let Some(link) = links.last_mut() else {
            continue;
        };
        if let Some(status) = text.strip_prefix("status: ") {
            link["carrier"] = match status {
                "active" | "running" | "associated" => json!(true),
                "no carrier" | "inactive" | "down" => json!(false),
                _ => Value::Null,
            };
        } else if let Some(rest) = text.strip_prefix("member: ") {
            let member = rest
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_owned();
            match bridges.iter_mut().find(|b| b["name"] == current) {
                Some(bridge) => bridge["members"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!(member)),
                None => bridges.push(json!({"name":current,"members":[member]})),
            }
        } else if let Some(rest) = text.strip_prefix("vlan: ") {
            let id = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<u16>().ok());
            let parent = rest
                .split_once("parent interface: ")
                .map(|(_, p)| p.split_whitespace().next().unwrap_or_default().to_owned());
            if let (Some(id), Some(parent)) = (id, parent) {
                if (1..=4094).contains(&id) && !parent.is_empty() {
                    vlans.push(json!({"name":current,"vlan":id,"parent":parent}));
                }
            }
        } else if let Some(rest) = text.strip_prefix("ssid ") {
            // "ssid NAME channel 6 (2437 MHz 11g) bssid ..."; names with spaces are quoted.
            let ssid = if let Some(quoted) = rest.strip_prefix('"') {
                quoted.split_once('"').map(|(s, _)| s.to_owned())
            } else {
                rest.split_whitespace().next().map(str::to_owned)
            };
            wireless.push(json!({"interface":current,"ssid":ssid}));
        }
    }
    for bridge in &bridges {
        for member in bridge["members"].as_array().into_iter().flatten() {
            if let Some(link) = links.iter_mut().find(|l| l["name"] == *member) {
                link["master"] = bridge["name"].clone();
            }
        }
    }
    json!({"topology":{"complete":true,"links":links,"bridges":bridges,"vlans":vlans},"wireless":wireless})
}

/// MACs from `ifconfig IF list sta` (header line, then one station per line).
pub fn parse_sta_list(output: &str) -> Result<Vec<String>> {
    let mut clients = Vec::new();
    for line in output.lines().skip(1) {
        let Some(mac) = line.split_whitespace().next() else {
            continue;
        };
        if !is_mac(mac) {
            return Err("invalid station MAC".into());
        }
        let mac = mac.to_ascii_lowercase();
        if !clients.contains(&mac) {
            clients.push(mac);
        }
    }
    Ok(clients)
}

pub fn freebsd_survey(platform: Platform) -> Result<Value> {
    let ifconfig = kernel::tool("ifconfig")?;
    let parsed = parse_ifconfig(&kernel::command(&ifconfig, &["-a"])?);
    let kenv = |key: &str| {
        kernel::tool("kenv")
            .and_then(|tool| kernel::command(&tool, &["-q", key]))
            .ok()
            .map(|v| v.trim().chars().take(128).collect::<String>())
            .filter(|v| !v.is_empty())
    };
    let version = first_line("/etc/version");
    let mut slots = Vec::new();
    let mut interfaces = Vec::new();
    let mut clients = Vec::new();
    let mut complete = true;
    for item in parsed["wireless"].as_array().into_iter().flatten() {
        let name = item["interface"].as_str().unwrap_or_default();
        slots.push(json!({"slot":name,"interface":name,"ssid":item["ssid"],"enabled":true,"authentication":null}));
        let stations =
            kernel::command(&ifconfig, &[name, "list", "sta"]).and_then(|o| parse_sta_list(&o));
        interfaces.push(
            json!({"interface":name,"associationAvailable":stations.is_ok(),"apIsolate":null}),
        );
        match stations {
            Ok(macs) => clients.extend(
                macs.into_iter()
                    .map(|mac| json!({"mac":mac,"interface":name,"vlan":null})),
            ),
            Err(_) => complete = false,
        }
    }
    let topology = parsed["topology"].clone();
    Ok(json!({
        "model": kenv("smbios.system.product").or_else(|| Some(platform.name().to_owned())),
        "revision": version,
        "firmwareBuild": version,
        "radios": slots.iter().map(|s| s["interface"].clone()).collect::<Vec<_>>(),
        "lanMembers": lan_members(&topology),
        "ssidSlots": slots,
        "wirelessClients": {"api":1,"complete":complete && !interfaces.is_empty(),"interfaces":interfaces,"clients":clients},
        "topology": topology,
    }))
}

// ---- Start at boot ----

/// Where `aethon setup --boot` makes Aethon start, per platform.
#[derive(Debug, PartialEq, Eq)]
pub enum BootHook {
    /// One tagged line in a shell script (Merlin services-start, OpenWrt rc.local).
    ScriptLine(&'static str),
    /// One tagged line in DD-WRT's `rc_startup` NVRAM startup script.
    DdWrtStartup,
    /// A FreeBSD local startup script, run with `start` at boot (pfSense too).
    RcD(&'static str),
}

pub fn boot_hook(platform: Platform) -> Option<BootHook> {
    match platform {
        Platform::Merlin => Some(BootHook::ScriptLine("/jffs/scripts/services-start")),
        Platform::OpenWrt => Some(BootHook::ScriptLine("/etc/rc.local")),
        Platform::DdWrt => Some(BootHook::DdWrtStartup),
        Platform::PfSense | Platform::FreeBsd => {
            Some(BootHook::RcD("/usr/local/etc/rc.d/aethon.sh"))
        }
        // Stock Asuswrt runs no user scripts; generic Linux has its own init system.
        Platform::Asuswrt | Platform::Linux => None,
    }
}

/// Replaces lines ending in `tag` with `line`. A trailing `exit 0` (OpenWrt's
/// rc.local) stays last so the new line still runs.
pub fn with_tagged_line(current: &str, line: &str, tag: &str) -> String {
    let mut lines: Vec<&str> = current.lines().filter(|l| !l.ends_with(tag)).collect();
    let exit = lines
        .iter()
        .rposition(|l| !l.trim().is_empty())
        .filter(|&i| lines[i].trim() == "exit 0");
    match exit {
        Some(i) => lines.insert(i, line),
        None => lines.push(line),
    }
    lines.join("\n") + "\n"
}

pub fn rc_d_script(serve: &str, marker: &str) -> String {
    format!(
        "#!/bin/sh\n{marker}: starts the read-only management API at boot.\n\
case \"$1\" in start|'') /usr/sbin/daemon -f /bin/sh {serve} ;; esac\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn fake_root(files: &[(&str, &str)]) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "aethon-platform-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        for (path, text) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn detects_each_platform() {
        let asus: HashMap<&str, &str> = [("productid", "RT-AX88U"), ("firmver", "3.0.0.4")].into();
        fn lookup(map: &HashMap<&'static str, &'static str>) -> impl FnMut(&str) -> Option<String> {
            let map: HashMap<String, String> = map
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            move |key: &str| map.get(key).cloned()
        }
        let empty = fake_root(&[]);
        assert_eq!(detect_in(&empty, false, lookup(&asus)), Platform::Asuswrt);
        let merlin = fake_root(&[("usr/sbin/helper.sh", "#!/bin/sh\n")]);
        assert_eq!(detect_in(&merlin, false, lookup(&asus)), Platform::Merlin);
        let mut tagged = asus.clone();
        tagged.insert("3rd-party", "merlin");
        assert_eq!(detect_in(&empty, false, lookup(&tagged)), Platform::Merlin);
        let ddwrt: HashMap<&str, &str> = [("DD_BOARD", "Netgear R7000")].into();
        assert_eq!(detect_in(&empty, false, lookup(&ddwrt)), Platform::DdWrt);
        let openwrt = fake_root(&[("etc/openwrt_release", "DISTRIB_ID='OpenWrt'\n")]);
        assert_eq!(detect_in(&openwrt, false, |_| None), Platform::OpenWrt);
        assert_eq!(detect_in(&empty, false, |_| None), Platform::Linux);
        let pfsense = fake_root(&[("etc/platform", "pfSense\n")]);
        assert_eq!(detect_in(&pfsense, true, |_| None), Platform::PfSense);
        assert_eq!(detect_in(&empty, true, |_| None), Platform::FreeBsd);
        for root in [empty, merlin, openwrt, pfsense] {
            fs::remove_dir_all(root).unwrap();
        }
    }

    const IW_DEV: &str = "phy#1\n\tInterface phy1-ap0\n\t\tifindex 12\n\t\twdev 0x100000002\n\t\taddr 02:00:00:00:01:00\n\t\tssid Home 5G\n\t\ttype AP\n\t\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz\n\
phy#0\n\tInterface phy0-ap1\n\t\tssid Guest\n\t\ttype AP\n\tInterface phy0-ap0\n\t\tssid Home\n\t\ttype AP\n\tInterface phy0-sta0\n\t\ttype managed\n";

    #[test]
    fn parses_iw_dev() {
        let interfaces = parse_iw_dev(IW_DEV);
        assert_eq!(interfaces.len(), 4);
        assert_eq!(
            interfaces[0],
            WirelessInterface {
                phy: "phy1".into(),
                name: "phy1-ap0".into(),
                kind: Some("AP".into()),
                ssid: Some("Home 5G".into())
            }
        );
        assert_eq!(interfaces[3].kind.as_deref(), Some("managed"));
        assert_eq!(interfaces[3].ssid, None);
    }

    #[test]
    fn nl80211_inventory_lists_access_points_and_stations() {
        let (radios, slots, wireless) = nl80211(|args| {
            match args {
            ["dev"] => Ok(IW_DEV.into()),
            ["dev", "phy1-ap0", "station", "dump"] => Ok("Station 02:AA:00:00:00:01 (on phy1-ap0)\n\tinactive time:\t10 ms\nStation 02:aa:00:00:00:01 (on phy1-ap0)\n".into()),
            ["dev", "phy0-ap0", "station", "dump"] => Ok(String::new()),
            ["dev", "phy0-ap1", "station", "dump"] => Err("busy".into()),
            other => panic!("unexpected iw {other:?}"),
        }
        });
        assert_eq!(radios, ["phy0", "phy1"]);
        assert_eq!(slots.len(), 3);
        assert_eq!(slots[0]["ssid"], "Home 5G");
        assert_eq!(wireless["complete"], false);
        assert_eq!(
            wireless["clients"],
            json!([{"mac":"02:aa:00:00:00:01","interface":"phy1-ap0","vlan":null}])
        );
        let (radios, slots, wireless) = nl80211(|_| Err("no iw".into()));
        assert!(radios.is_empty() && slots.is_empty());
        assert_eq!(wireless["complete"], false);
        assert!(parse_station_dump("Station not-a-mac (on x)").is_err());
    }

    #[test]
    fn openwrt_board_identity() {
        let identity = openwrt_identity(r#"{"kernel":"6.6.93","hostname":"OpenWrt","model":"GL.iNet GL-MT6000","board_name":"glinet,gl-mt6000","release":{"distribution":"OpenWrt","version":"24.10.2","revision":"r28739-d9340319c6","target":"mediatek/filogic"}}"#).unwrap();
        assert_eq!(
            identity,
            json!({"model":"GL.iNet GL-MT6000","revision":"r28739-d9340319c6","firmwareBuild":"24.10.2"})
        );
        assert!(openwrt_identity("not json").is_err());
    }

    #[test]
    fn freebsd_ifconfig() {
        let output = "igb0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tether 00:08:a2:00:00:01\n\tstatus: active\n\
igb1: flags=8963<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tstatus: no carrier\n\
vlan10: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tvlan: 10 vlanproto: 802.1q vlanpcp: 0 parent interface: igb0\n\tgroups: vlan\n\
wlan0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tssid \"Home Net\" channel 6 (2437 MHz 11g ht/20) bssid 02:00:00:00:00:02\n\tstatus: running\n\
bridge0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tid 00:00:00:00:00:00 priority 32768\n\tmember: wlan0 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n\tmember: igb1 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>\n\tgroups: bridge\n";
        let parsed = parse_ifconfig(output);
        let topology = &parsed["topology"];
        assert_eq!(topology["links"].as_array().unwrap().len(), 5);
        assert_eq!(
            topology["links"][0],
            json!({"name":"igb0","master":null,"carrier":true})
        );
        assert_eq!(
            topology["links"][1],
            json!({"name":"igb1","master":"bridge0","carrier":false})
        );
        assert_eq!(
            topology["vlans"],
            json!([{"name":"vlan10","vlan":10,"parent":"igb0"}])
        );
        assert_eq!(
            topology["bridges"],
            json!([{"name":"bridge0","members":["wlan0","igb1"]}])
        );
        assert_eq!(
            parsed["wireless"],
            json!([{"interface":"wlan0","ssid":"Home Net"}])
        );
        assert_eq!(lan_members(topology), vec![json!("wlan0"), json!("igb1")]);
        assert_eq!(
            parse_sta_list("ADDR               AID CHAN RATE RSSI IDLE  TXSEQ  RXSEQ CAPS FLAG\n02:00:00:00:00:09    1    6  54M 25.0    0     12   3456 EPS  AQEHTRS\n").unwrap(),
            ["02:00:00:00:00:09"]
        );
        assert!(parse_sta_list("ADDR\nnot-a-mac 1\n").is_err());
    }

    #[test]
    fn boot_hooks() {
        assert_eq!(boot_hook(Platform::Asuswrt), None);
        assert_eq!(
            boot_hook(Platform::Merlin),
            Some(BootHook::ScriptLine("/jffs/scripts/services-start"))
        );
        let rc_local = "# Put your custom commands here that should be executed once\n# the system init finished. By default this file does nothing.\n\nexit 0\n";
        let updated = with_tagged_line(
            rc_local,
            "/etc/aethon/serve.sh & # aethon setup",
            "# aethon setup",
        );
        assert!(
            updated.ends_with("/etc/aethon/serve.sh & # aethon setup\nexit 0\n"),
            "{updated}"
        );
        // Idempotent, and an old line is replaced rather than duplicated.
        assert_eq!(
            with_tagged_line(
                &updated,
                "/etc/aethon/serve.sh & # aethon setup",
                "# aethon setup"
            ),
            updated
        );
        let moved = with_tagged_line(
            &updated,
            "/opt/aethon/serve.sh & # aethon setup",
            "# aethon setup",
        );
        assert_eq!(moved.matches("# aethon setup").count(), 1);
        assert!(moved.contains("/opt/aethon"));
        assert_eq!(
            with_tagged_line("", "x # aethon setup", "# aethon setup"),
            "x # aethon setup\n"
        );
        assert_eq!(
            with_tagged_line("#!/bin/sh\nother\n", "x # aethon setup", "# aethon setup"),
            "#!/bin/sh\nother\nx # aethon setup\n"
        );
        let script = rc_d_script(
            "'/usr/local/aethon/serve.sh'",
            "# Generated by aethon setup",
        );
        assert!(script.contains("daemon -f /bin/sh '/usr/local/aethon/serve.sh'"));
    }
}
