//! Linux kernel readback and fixed iproute2 commands for the local trial.
use crate::{transaction::Operation, Result};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Read},
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub fn tool(name: &str) -> Result<String> {
    for directory in ["/sbin", "/usr/sbin", "/bin", "/usr/bin"] {
        let path = format!("{directory}/{name}");
        if Path::new(&path).is_file() {
            return Ok(path);
        }
    }
    Err(format!("required tool unavailable: {name}").into())
}

/// Asks the kernel to SIGKILL the calling process when its parent exits.
/// SAFETY: async-signal-safe; called only between fork and exec.
#[cfg(target_os = "linux")]
unsafe fn parent_death_signal() -> libc::c_int {
    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0)
}

#[cfg(target_os = "freebsd")]
unsafe fn parent_death_signal() -> libc::c_int {
    let mut signal: libc::c_int = libc::SIGKILL;
    libc::procctl(
        libc::P_PID,
        0,
        libc::PROC_PDEATHSIG_CTL,
        (&mut signal as *mut libc::c_int).cast(),
    )
}

// All callers use fixed queries or typed operations; no shell is involved.
pub fn command(program: &str, args: &[&str]) -> Result<String> {
    command_within(program, args, Duration::from_secs(3))
}

/// `command` with a longer deadline, for slow fixed firmware commands.
pub fn command_within(program: &str, args: &[&str], limit: Duration) -> Result<String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let parent = std::process::id();
    // SAFETY: these syscalls run in the child before exec. A staging
    // process killed mid-command must not leave a mutating subprocess behind.
    unsafe {
        command.pre_exec(move || {
            if parent_death_signal() < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() as u32 != parent {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "parent exited"));
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let result = (|| -> Result<String> {
        let mut stdout = child.stdout.take().ok_or("missing stdout")?;
        let fd = stdout.as_raw_fd();
        // SAFETY: fd belongs to the live pipe owned by stdout.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        let start = Instant::now();
        let mut data = Vec::new();
        let mut buffer = [0; 4096];
        let mut eof = false;
        loop {
            if start.elapsed() > limit {
                return Err("kernel command timed out".into());
            }
            if !eof {
                match stdout.read(&mut buffer) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        data.extend_from_slice(&buffer[..n]);
                        if data.len() > 65536 {
                            return Err("kernel command output too large".into());
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
            if let Some(status) = child.try_wait()? {
                if !status.success() {
                    return Err(format!("kernel command failed: {program} {args:?}").into());
                }
                if eof {
                    return Ok(String::from_utf8(data)?);
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub fn interface_index(name: &str) -> Result<u32> {
    Ok(
        fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))?
            .trim()
            .parse()?,
    )
}

pub fn alias(name: &str) -> Result<String> {
    Ok(
        fs::read_to_string(format!("/sys/class/net/{name}/ifalias"))?
            .trim_end()
            .to_owned(),
    )
}

pub fn admin_up(name: &str) -> Result<bool> {
    let flags = fs::read_to_string(format!("/sys/class/net/{name}/flags"))?;
    Ok(u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)? & 1 != 0)
}

pub fn topology() -> Result<Value> {
    crate::topology::survey(
        Path::new("/sys/class/net"),
        Path::new("/proc/net/vlan/config"),
    )
}

pub fn execute(operation: &Operation, marker: &str) -> Result<()> {
    let ip = tool("ip")?;
    let vlan_string;
    let args: Vec<&str> = match operation {
        Operation::CreateBridge(name) => vec!["link", "add", "name", name, "type", "bridge"],
        Operation::CreateTagged {
            parent,
            interface,
            vlan,
        } => {
            vlan_string = vlan.to_string();
            vec![
                "link",
                "add",
                "link",
                parent,
                "name",
                interface,
                "type",
                "vlan",
                "id",
                &vlan_string,
            ]
        }
        Operation::Attach { bridge, interface } => {
            vec!["link", "set", "dev", interface, "master", bridge]
        }
        Operation::Detach { interface, .. } => vec!["link", "set", "dev", interface, "nomaster"],
        Operation::Activate(interface) => vec!["link", "set", "dev", interface, "up"],
        Operation::Deactivate(interface) => vec!["link", "set", "dev", interface, "down"],
        Operation::DeleteBridge(name) => vec!["link", "del", "dev", name],
        Operation::DeleteTagged { interface, .. } => vec!["link", "del", "dev", interface],
    };
    command(&ip, &args)?;
    // Suppress IPv6 link-local on newly created AP-side L2 interfaces.
    // This affects only owned interfaces, not forwarding of client IPv6 frames.
    if let Operation::CreateBridge(name)
    | Operation::CreateTagged {
        interface: name, ..
    } = operation
    {
        command(&ip, &["link", "set", "dev", name, "alias", marker])?;
        if alias(name)? != marker {
            return Err("created interface lacks ownership marker".into());
        }
        let path = format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6");
        if Path::new(&path).exists() {
            fs::write(&path, "1\n")?;
        }
    }
    Ok(())
}

/// Takes one guest BSS off the air or puts it back (Broadcom `wl`). Moving a
/// guest between bridges keeps it down, so stations reassociate and renew
/// their addresses on the new network instead of keeping the old lease.
pub fn bss(slot: &str, up: bool) -> Result<()> {
    if !crate::assign::GUEST_SLOTS.contains(&slot) {
        return Err("only guest BSS slots may be switched".into());
    }
    // The namespace lab has no radios: it records the switch instead.
    #[cfg(feature = "lab")]
    if let Some(log) = std::env::var_os("AETHON_LAB_WL_LOG") {
        use std::io::Write;
        let mut file = fs::OpenOptions::new().create(true).append(true).open(log)?;
        writeln!(file, "{slot} {}", if up { "up" } else { "down" })?;
        return Ok(());
    }
    command(
        &tool("wl")?,
        &["-i", slot, "bss", if up { "up" } else { "down" }],
    )?;
    Ok(())
}

/// Renames one Wi-Fi network the way the firmware's web interface does: the
/// fixed `{slot}_ssid` NVRAM key, a commit, then a wireless restart.
pub fn rename_ssid(slot: &str, ssid: &str) -> Result<()> {
    if !crate::assign::RENAMABLE.contains(&slot) {
        return Err("unknown Wi-Fi slot".into());
    }
    let nvram = tool("nvram")?;
    let key = format!("{slot}_ssid");
    command(&nvram, &["set", &format!("{key}={ssid}")])?;
    if command(&nvram, &["get", &key])?.trim_end_matches('\n') != ssid {
        return Err("NVRAM did not keep the new SSID".into());
    }
    command_within(&nvram, &["commit"], Duration::from_secs(20))?;
    command_within(
        &tool("service")?,
        &["restart_wireless"],
        Duration::from_secs(10),
    )?;
    Ok(())
}

/// Whether the owner has this guest BSS switched on in NVRAM. Aethon never
/// brings up a BSS the owner turned off.
pub fn bss_enabled(slot: &str) -> bool {
    #[cfg(feature = "lab")]
    if std::env::var_os("AETHON_LAB_WL_LOG").is_some() {
        return true;
    }
    crate::nvram(&format!("{slot}_bss_enabled")).is_ok_and(|v| v == "1")
}

// Read-only conflict guard: configured ownership and observed stale state
// are independent. Never repair or remove another add-on's rules here.
fn mentions_slot(text: &str, slot: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+')))
        .any(|word| {
            word == slot
                || word
                    .strip_suffix('+')
                    .is_some_and(|prefix| !prefix.is_empty() && slot.starts_with(prefix))
        })
}

fn yazfi_disabled(config: &str, slot: &str) -> bool {
    let key = format!("{}_ENABLED=", slot.replace('.', ""));
    let mut matches = config
        .lines()
        .filter_map(|line| line.trim().strip_prefix(&key));
    matches
        .next()
        .is_some_and(|value| matches!(value.trim(), "false" | "\"false\"" | "'false'"))
        && matches.next().is_none()
}

pub fn guest_conflicts(slot: &str) -> Result<()> {
    let config = Path::new("/jffs/addons/YazFi.d/config");
    match fs::read_to_string(config) {
        Ok(contents) if !yazfi_disabled(&contents, slot) => {
            return Err("YazFi ownership enabled or ambiguous".into())
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    match fs::read_to_string("/jffs/addons/YazFi.d/.dnsmasq") {
        Ok(contents) if mentions_slot(&contents, slot) => {
            return Err("stale YazFi DHCP configuration".into())
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    let addresses = command(&tool("ip")?, &["-4", "addr", "show", "dev", slot])?;
    if addresses
        .lines()
        .any(|l| l.trim_start().starts_with("inet "))
    {
        return Err("guest has a local IPv4 address".into());
    }
    let rules = command(&tool("iptables-save")?, &[])?;
    if mentions_slot(&rules, slot) {
        return Err("guest has existing iptables rules".into());
    }
    let ebtables = tool("ebtables")?;
    for table in ["filter", "nat", "broute"] {
        let rules = command(&ebtables, &["-t", table, "-L"])?;
        if mentions_slot(&rules, slot) {
            return Err(format!("guest has existing ebtables {table} rules").into());
        }
    }
    Ok(())
}

// Route -> next-hop neighbor -> learned nonlocal bridge port -> interface.
// No packet transmission, cable manipulation, or MAC-based authorization.
pub fn uplink_proof(controller: std::net::Ipv4Addr) -> Result<Value> {
    let ip = tool("ip")?;
    let controller = controller.to_string();
    let route = command(&ip, &["-4", "route", "get", &controller])?;
    let fields: Vec<_> = route.split_whitespace().collect();
    let value_after = |key| {
        fields
            .windows(2)
            .find(|pair| pair[0] == key)
            .map(|pair| pair[1])
    };
    if value_after("dev") != Some("br0") {
        return Err("controller route does not use br0".into());
    }
    let next_hop = value_after("via").unwrap_or(&controller);
    let next_hop: std::net::Ipv4Addr = next_hop.parse()?;
    let next_hop = next_hop.to_string();
    let neighbor = command(&ip, &["neigh", "show", "to", &next_hop, "dev", "br0"])?;
    let neighbor_fields: Vec<_> = neighbor.split_whitespace().collect();
    if neighbor.lines().count() != 1
        || neighbor_fields
            .iter()
            .any(|v| matches!(*v, "FAILED" | "INCOMPLETE"))
    {
        return Err("controller next hop is not learned".into());
    }
    let mac = neighbor_fields
        .windows(2)
        .find(|pair| pair[0] == "lladdr")
        .map(|pair| pair[1])
        .ok_or("controller next hop has no MAC")?;
    let fdb = command(&tool("brctl")?, &["showmacs", "br0"])?;
    let port = fdb_port(&fdb, mac)?;
    let mut names = Vec::new();
    for entry in fs::read_dir("/sys/class/net/br0/brif")? {
        let entry = entry?;
        let raw = fs::read_to_string(entry.path().join("port_no"))?;
        let raw = raw.trim();
        let number = if let Some(hex) = raw.strip_prefix("0x") {
            u32::from_str_radix(hex, 16)?
        } else {
            raw.parse()?
        };
        if number == port {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    if names.len() != 1 {
        return Err("uplink bridge port is ambiguous".into());
    }
    Ok(
        json!({"controllerIp":controller,"bridge":"br0","uplink":names[0],"method":"route-neighbor-bridge-fdb"}),
    )
}

fn fdb_port(fdb: &str, mac: &str) -> Result<u32> {
    let ports: Vec<u32> = fdb
        .lines()
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() >= 3 && fields[1].eq_ignore_ascii_case(mac) && fields[2] == "no" {
                fields[0].parse().ok()
            } else {
                None
            }
        })
        .collect();
    if ports.len() != 1 {
        return Err("next-hop FDB port is absent or ambiguous".into());
    }
    Ok(ports[0])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_guest_addon_conflicts() {
        assert!(mentions_slot("-p IPv4 -i wl0.1 -j DROP", "wl0.1"));
        assert!(mentions_slot("dhcp-range=wl0.1,192.168.2.2", "wl0.1"));
        assert!(mentions_slot("-i wl+ -j DROP", "wl0.1"));
        assert!(!mentions_slot("-i wl1.1 -j DROP", "wl0.1"));
        assert!(yazfi_disabled("wl01_ENABLED=false", "wl0.1"));
        assert!(!yazfi_disabled("wl01_ENABLED=true", "wl0.1"));
        assert!(!yazfi_disabled(
            "wl01_ENABLED=false\nwl01_ENABLED=true",
            "wl0.1"
        ));
        assert!(!yazfi_disabled("wl11_ENABLED=false", "wl0.1"));
    }

    #[test]
    fn bridge_fdb_requires_unique_nonlocal_match() {
        let sample = "port no mac addr is local? ageing timer\n  4 02:00:00:00:00:01 no 0.20\n  1 02:00:00:00:00:01 yes 0.00";
        assert_eq!(fdb_port(sample, "02:00:00:00:00:01").unwrap(), 4);
        assert!(fdb_port(sample, "02:00:00:00:00:02").is_err());
        assert!(fdb_port(
            &format!("{sample}\n  5 02:00:00:00:00:01 no 0.20"),
            "02:00:00:00:00:01"
        )
        .is_err());
    }
}
