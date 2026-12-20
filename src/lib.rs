//! Read-only router management agent. All firmware queries are local and fixed.
//! Asuswrt-Merlin 388 in AP mode is qualified; other platforms are untested.
mod kernel;
mod planner;
mod platform;
mod setup;
mod topology;
mod transaction;
mod trial;

use ring::rand::{SecureRandom, SystemRandom};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Asuswrt (Merlin or stock) identity from NVRAM. Only Merlin 388 in AP mode
/// is qualified; anything else is reported, marked unqualified.
fn inventory(
    platform: platform::Platform,
    mut get: impl FnMut(&str) -> Result<String>,
) -> Result<Value> {
    let mode = get("sw_mode")?;
    let build = get("buildno")?;
    let supported_build = build == "388"
        || build.strip_prefix("388.").is_some_and(|revision| {
            !revision.is_empty() && revision.bytes().all(|c| c.is_ascii_digit())
        });
    let qualified = platform == platform::Platform::Merlin
        && mode == "3"
        && get("firmver")? == "3.0.0.4"
        && supported_build;
    let mode = match mode.as_str() {
        "1" => Some("router"),
        "2" => Some("repeater"),
        "3" => Some("ap"),
        "4" => Some("media-bridge"),
        _ => None,
    };
    Ok(
        json!({"api":1,"qualified":qualified,"mode":mode,"model":get("productid")?,"revision":get("extendno")?,"firmwareBuild":build,
        "radios":get("wl_ifnames")?.split_whitespace().collect::<Vec<_>>(),
        "lanMembers":get("lan_ifnames")?.split_whitespace().collect::<Vec<_>>() }),
    )
}

fn nvram(key: &str) -> Result<String> {
    let out = kernel::command(&kernel::tool("nvram")?, &["get", key])?;
    if out.len() > 4096 {
        return Err("nvram read failed".into());
    }
    Ok(out.trim_end().to_owned())
}

// Fixed firmware slots and nonsecret fields; never read the Wi-Fi or RADIUS keys.
fn ssid_slots(mut get: impl FnMut(&str) -> Result<String>) -> Vec<Value> {
    let mut slots = Vec::new();
    for radio in 0..2 {
        for bss in 0..4 {
            let slot = if bss == 0 {
                format!("wl{radio}")
            } else {
                format!("wl{radio}.{bss}")
            };
            let interface = get(&format!("{slot}_ifname"))
                .ok()
                .filter(|name| !name.is_empty());
            let ssid = get(&format!("{slot}_ssid"))
                .ok()
                .filter(|name| !name.is_empty());
            if ssid.is_none() && interface.is_none() {
                continue;
            }
            slots.push(json!({
                "slot":slot,
                "interface":interface,
                "ssid":ssid,
                "enabled":get(&format!("{slot}_bss_enabled")).ok().and_then(|v| match v.as_str() {
                    "1" => Some(true), "0" => Some(false), _ => None
                }),
                "authentication":get(&format!("{slot}_auth_mode_x")).ok().filter(|v| !v.is_empty()),
            }));
        }
    }
    slots
}

fn parse_associations(output: &str) -> Result<Vec<String>> {
    let mut clients = Vec::new();
    for line in output.lines().filter(|line| !line.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let mac = fields
            .next()
            .filter(|field| *field == "assoclist")
            .and_then(|_| fields.next())
            .ok_or("invalid association record")?;
        if fields.next().is_some()
            || mac.len() != 17
            || !mac
                .split(':')
                .all(|octet| octet.len() == 2 && octet.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return Err("invalid association MAC".into());
        }
        let mac = mac.to_ascii_lowercase();
        if !clients.contains(&mac) {
            clients.push(mac);
        }
    }
    Ok(clients)
}

fn wireless_query(interface: &str, query: &str) -> Result<String> {
    let out = kernel::command("/usr/sbin/wl", &["-i", interface, query])?;
    if out.len() > 16384 {
        return Err("wireless query failed".into());
    }
    Ok(out.trim_end().to_owned())
}

fn client_inventory(
    observed: &Value,
    mut query: impl FnMut(&str, &str) -> Result<String>,
) -> Value {
    let mut interfaces = Vec::new();
    let mut clients = Vec::new();
    let mut complete = true;
    // Physical radios come from firmware; only a fixed set of guest BSS names is allowed.
    let radios = observed["radios"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    let members = observed["lanMembers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str);
    let mut names: Vec<&str> = radios
        .filter(|name| {
            name.strip_prefix("eth").is_some_and(|suffix| {
                !suffix.is_empty()
                    && suffix.len() <= 2
                    && suffix.bytes().all(|c| c.is_ascii_digit())
            })
        })
        .collect();
    let guest_slots = observed["ssidSlots"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|slot| slot["enabled"] == true)
        .filter_map(|slot| slot["interface"].as_str());
    for name in members.chain(guest_slots) {
        if matches!(
            name,
            "wl0.1" | "wl0.2" | "wl0.3" | "wl1.1" | "wl1.2" | "wl1.3"
        ) && !names.contains(&name)
        {
            names.push(name);
        }
    }
    names.sort_unstable();
    names.dedup();
    for interface in names {
        let associations = query(interface, "assoclist").and_then(|out| parse_associations(&out));
        let isolated = query(interface, "ap_isolate")
            .ok()
            .and_then(|value| match value.as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            });
        let available = associations.is_ok();
        if let Ok(macs) = associations {
            clients.extend(
                macs.into_iter()
                    .map(|mac| json!({"mac":mac,"interface":interface,"vlan":null})),
            );
        } else {
            complete = false;
        }
        interfaces.push(
            json!({"interface":interface,"associationAvailable":available,"apIsolate":isolated}),
        );
    }
    json!({"api":1,"complete":complete && !interfaces.is_empty(),"interfaces":interfaces,"clients":clients})
}

fn survey() -> Result<Value> {
    use platform::Platform;
    let platform = platform::detect();
    let mut observed = match platform {
        Platform::Merlin | Platform::Asuswrt => {
            let mut observed = inventory(platform, nvram)?;
            observed["ssidSlots"] = json!(ssid_slots(nvram));
            observed["wirelessClients"] = client_inventory(&observed, wireless_query);
            observed
        }
        Platform::PfSense | Platform::FreeBsd => platform::freebsd_survey(platform)?,
        // Broadcom DD-WRT has no nl80211; it shares Asuswrt's wl and NVRAM layout.
        Platform::DdWrt if kernel::tool("iw").is_err() => {
            let text = |key: &str| nvram(key).ok().filter(|v| !v.is_empty());
            let radios = text("wl_ifnames").unwrap_or_else(|| {
                (0..3)
                    .filter_map(|r| text(&format!("wl{r}_ifname")))
                    .collect::<Vec<_>>()
                    .join(" ")
            });
            let mut observed = json!({
                "model": text("DD_BOARD"), "revision": text("os_version"), "firmwareBuild": text("os_version"),
                "mode": text("wl0_mode"),
                "radios": radios.split_whitespace().collect::<Vec<_>>(),
                "lanMembers": text("lan_ifnames").unwrap_or_default().split_whitespace().collect::<Vec<_>>(),
            });
            observed["ssidSlots"] = json!(ssid_slots(nvram));
            observed["wirelessClients"] = client_inventory(&observed, wireless_query);
            observed
        }
        _ => platform::linux_survey(platform, platform::nvram)?,
    };
    observed["api"] = json!(1);
    observed["platform"] = json!(platform.id());
    observed["platformName"] = json!(platform.name());
    if !observed["qualified"].is_boolean() {
        observed["qualified"] = json!(false);
    }
    if observed.get("topology").is_none() {
        observed["topology"] = topology::survey(
            Path::new("/sys/class/net"),
            Path::new("/proc/net/vlan/config"),
        )
        .unwrap_or_else(|_| json!({"complete":false}));
    }
    if observed.get("lanMembers").is_none() {
        observed["lanMembers"] = json!(platform::lan_members(&observed["topology"]));
    }
    Ok(observed)
}

fn verifier(token: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, token)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Generate controller-side credentials in a new private directory.
fn keygen(directory: &Path) -> Result<()> {
    let mut random = [0u8; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "secure random generation failed")?;
    let token: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    fs::DirBuilder::new().mode(0o700).create(directory)?;
    let result = (|| -> Result<()> {
        for (name, value) in [
            ("token", token.clone()),
            ("token.sha256", verifier(token.as_bytes())),
        ] {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(directory.join(name))?;
            file.write_all(value.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(directory.join("token"));
        let _ = fs::remove_file(directory.join("token.sha256"));
        let _ = fs::remove_dir(directory);
    }
    result
}

fn route(data: &[u8], token: &[u8], read: impl FnOnce() -> Result<Value>) -> (u16, Value) {
    if data.len() > 8192 {
        return (400, json!("invalid request"));
    }
    let mut fields = [httparse::EMPTY_HEADER; 24];
    let mut req = httparse::Request::new(&mut fields);
    if !matches!(req.parse(data),Ok(httparse::Status::Complete(n)) if n==data.len()) {
        return (400, json!("invalid request"));
    }
    let mut lengths = req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("content-length"));
    if lengths.next().is_some_and(|h| h.value != b"0")
        || lengths.next().is_some()
        || req
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("transfer-encoding"))
    {
        return (400, json!("invalid request framing"));
    }
    let mut auth = req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("authorization"));
    let valid = auth
        .next()
        .and_then(|h| h.value.strip_prefix(b"Bearer "))
        .is_some_and(|v| bool::from(verifier(v).as_bytes().ct_eq(token)));
    if !valid || auth.next().is_some() {
        return (401, json!("unauthorized"));
    }
    match (req.method, req.path) {
        (Some("GET"), Some("/v1/capabilities")) => (
            200,
            json!({"api":1,"permissions":["inventory:read"],"assignmentMethods":[],"writeSupported":false,"clientDiscovery":true}),
        ),
        (Some("GET"), Some("/v1/inventory")) => read()
            .map(|v| (200, v))
            .unwrap_or_else(|_| (503, json!("inventory unavailable"))),
        (Some("GET"), Some("/v1/clients")) => read()
            .map(|v| (200, v["wirelessClients"].clone()))
            .unwrap_or_else(|_| (503, json!("client inventory unavailable"))),
        _ => (404, json!("unknown operation")),
    }
}

fn private(path: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no arguments or memory side effects.
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } {
        return Err("private files must be owner-owned regular files, not symlinks".into());
    }
    if meta.mode() & 0o077 != 0 {
        return Err("private file permissions must exclude group and other".into());
    }
    Ok(())
}

/// Bounds a whole TLS exchange: each socket read or write may only use the
/// time left before `end`, so trickling bytes cannot hold the server.
struct Deadline {
    sock: TcpStream,
    end: Instant,
}

impl Deadline {
    fn remaining(&self) -> std::io::Result<Duration> {
        match self.end.checked_duration_since(Instant::now()) {
            Some(left) if !left.is_zero() => Ok(left),
            _ => Err(std::io::ErrorKind::TimedOut.into()),
        }
    }
}

impl Read for Deadline {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.sock.set_read_timeout(Some(self.remaining()?))?;
        self.sock.read(buf)
    }
}

impl Write for Deadline {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.sock.set_write_timeout(Some(self.remaining()?))?;
        self.sock.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.sock.flush()
    }
}

/// Serves one connection. Errors here concern only this client and must never
/// stop the listener.
fn handle(
    sock: TcpStream,
    config: &Arc<ServerConfig>,
    token: &[u8],
    survey: fn() -> Result<Value>,
) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(5);
    let mut conn = ServerConnection::new(config.clone())?;
    conn.set_buffer_limit(Some(16384));
    let mut stream = StreamOwned::new(conn, Deadline { sock, end });
    let mut data = Vec::new();
    let mut buf = [0; 1024];
    while data.len() < 8192 {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
        }
        if data.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    if data.len() > 8192 {
        return Ok(());
    }
    // Writing gets its own short budget, so a request that used the whole
    // read deadline still gets an answer.
    stream.sock.end = Instant::now() + Duration::from_secs(3);
    let (code, body) = route(&data, token, survey);
    let body = body.to_string();
    write!(stream,"HTTP/1.1 {code} Response\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len())?;
    stream.flush()?;
    Ok(())
}

/// The rustls crypto provider for the setup listener and its tests.
///
/// rustls deprecates its ring provider because ring has no post-quantum key
/// exchange. aethon stays on ring, so the static musl router builds need no
/// C/CMake toolchain; this keeps the TLS behaviour `ServerConfig::builder()`
/// gave before rustls 0.23.49 deprecated it.
#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn run() -> Result<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    if a.as_slice() == ["self-test"] {
        println!("{}", survey()?);
        return Ok(());
    }
    if a.first().is_some_and(|command| command == "setup") {
        return setup::run(&a[1..]);
    }
    if let [command, directory] = a.as_slice() {
        if command == "keygen" {
            return keygen(Path::new(directory));
        }
    }
    if let [command, observed, policy, slot, vlan] = a.as_slice() {
        if command == "plan-ssid" || command == "simulate-ssid" {
            let observed = serde_json::from_str(&fs::read_to_string(observed)?)?;
            let policy = serde_json::from_str(&fs::read_to_string(policy)?)?;
            let vlan = vlan.parse()?;
            let output = if command == "simulate-ssid" {
                let plan = planner::prepare(&observed, &policy, slot, vlan)?;
                transaction::simulate(&observed, &plan)?
            } else {
                planner::guest_vlan(&observed, &policy, slot, vlan)?
            };
            println!("{output}");
            return Ok(());
        }
    }
    #[cfg(feature = "lab")]
    if let [command, directory, seconds] = a.as_slice() {
        if command == "lab-trial" {
            println!(
                "{}",
                trial::lab_stage(Path::new(directory), seconds.parse()?, 50)?
            );
            return Ok(());
        }
    }
    #[cfg(feature = "lab")]
    if let [command, directory, seconds, vlan] = a.as_slice() {
        if command == "lab-trial" {
            println!(
                "{}",
                trial::lab_stage(Path::new(directory), seconds.parse()?, vlan.parse()?)?
            );
            return Ok(());
        }
    }
    match a.as_slice() {
        [command, address] if command == "uplink-proof" => {
            println!("{}", kernel::uplink_proof(address.parse()?)?);
            return Ok(());
        }
        [command, directory] if command == "trial-status" => {
            println!("{}", trial::status(Path::new(directory))?);
            return Ok(());
        }
        [command, directory] if command == "recover-ssid" => {
            return trial::recover(Path::new(directory));
        }
        [command, directory, marker] if command == "trial-watchdog" => {
            return trial::watchdog(Path::new(directory), marker);
        }
        [command, directory, policy, slot, vlan, seconds] if command == "trial-ssid" => {
            println!(
                "{}",
                trial::stage(
                    Path::new(directory),
                    Path::new(policy),
                    slot,
                    vlan.parse()?,
                    seconds.parse()?
                )?
            );
            return Ok(());
        }
        _ => {}
    }
    if a.len() != 6 || a[0] != "serve" {
        return Err("usage: aethon self-test | setup [--verifier HEX] [--replace] [--start] [--boot] DIRECTORY CONTROLLER_IP AP_IP[:PORT] | keygen NEW_DIRECTORY | plan-ssid INVENTORY POLICY SLOT VLAN | simulate-ssid INVENTORY POLICY SLOT VLAN | uplink-proof CONTROLLER_IP | trial-ssid STATE_DIR POLICY SLOT VLAN SECONDS | trial-status STATE_DIR | recover-ssid STATE_DIR | serve BIND_IP:PORT CONTROLLER_IP CERT_PEM KEY_PEM TOKEN_SHA256_FILE".into());
    }
    let bind: SocketAddr = a[1].parse()?;
    let peer: IpAddr = a[2].parse()?;
    if bind.ip().is_unspecified()
        || bind.ip().is_multicast()
        || bind.port() == 0
        || peer.is_unspecified()
        || peer.is_multicast()
    {
        return Err("explicit management and controller addresses required".into());
    }
    private(&a[4])?;
    private(&a[5])?;
    let secret = fs::read_to_string(&a[5])?;
    let token = secret.trim_end();
    if token.len() != 64
        || !token
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err("expected a lowercase SHA-256 token verifier".into());
    }
    let certs =
        CertificateDer::pem_file_iter(&a[3])?.collect::<std::result::Result<Vec<_>, _>>()?;
    let config = Arc::new(
        ServerConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, PrivateKeyDer::from_pem_file(&a[4])?)?,
    );
    let listener = TcpListener::bind(bind)?;
    loop {
        // Per-connection failures (a reset before accept completes, a bad
        // handshake, descriptor exhaustion) are logged and survived.
        let (sock, from) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("aethon: accept failed: {e}");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if from.ip() != peer {
            continue;
        }
        if let Err(e) = handle(sock, &config, token.as_bytes(), survey) {
            eprintln!("aethon: connection from {from} failed: {e}");
        }
    }
}

#[cfg(any(test, feature = "fuzzing"))]
mod fuzzing;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auth_before_inventory() {
        assert_eq!(
            route(
                b"GET /v1/inventory HTTP/1.1\r\n\r\n",
                verifier(b"secret").as_bytes(),
                || panic!()
            )
            .0,
            401
        );
    }
    #[test]
    fn capabilities() {
        assert_eq!(
            route(
                b"GET /v1/capabilities HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n",
                verifier(b"secret").as_bytes(),
                || panic!()
            )
            .0,
            200
        );
    }
    #[test]
    fn authenticated_requests_cannot_write() {
        let token = verifier(b"secret");
        for (method, path) in [
            ("POST", "/v1/assignments/stage"),
            ("POST", "/v1/transactions/example/confirm"),
            ("POST", "/v1/grants"),
            ("PUT", "/v1/inventory"),
            ("DELETE", "/v1/inventory"),
        ] {
            let request =
                format!("{method} {path} HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n");
            assert_eq!(
                route(request.as_bytes(), token.as_bytes(), || panic!()).0,
                404,
                "{method} {path}"
            );
        }
    }
    #[test]
    fn association_inventory_handles_partial_failure() {
        let observed =
            json!({"radios":["eth6","eth7"],"lanMembers":["eth0","eth6","eth7","wl0.1"]});
        let result = client_inventory(&observed, |interface, request| match (interface, request) {
            ("eth6", "assoclist") => {
                Ok("assoclist 02:00:00:00:00:01\nassoclist 02:00:00:00:00:01".into())
            }
            ("eth7", "assoclist") => Err("driver failed".into()),
            ("wl0.1", "assoclist") => Ok("".into()),
            (_, "ap_isolate") => Ok("1".into()),
            _ => panic!("unexpected query {interface} {request}"),
        });
        assert_eq!(result["complete"], false);
        assert_eq!(
            result["clients"],
            json!([{"mac":"02:00:00:00:00:01","interface":"eth6","vlan":null}])
        );
        assert_eq!(result["interfaces"].as_array().unwrap().len(), 3);
        assert!(parse_associations("assoclist invalid").is_err());
    }

    #[test]
    fn router_mode_is_reported_unqualified() {
        let result = inventory(platform::Platform::Merlin, |k| {
            Ok(match k {
                "sw_mode" => "1",
                "buildno" => "388.13",
                "productid" => "RT-AX88U",
                "extendno" => "0",
                "wl_ifnames" => "eth6 eth7",
                "lan_ifnames" => "eth1",
                _ => panic!("unexpected NVRAM key: {k}"),
            }
            .into())
        })
        .unwrap();
        assert_eq!(result["qualified"], false);
        assert_eq!(result["mode"], "router");
    }
    #[test]
    fn qualifies_only_merlin_388_ap_mode() {
        for (platform, build, qualified) in [
            (platform::Platform::Merlin, "388", true),
            (platform::Platform::Merlin, "388.13", true),
            (platform::Platform::Merlin, "3880", false),
            (platform::Platform::Merlin, "388.", false),
            (platform::Platform::Merlin, "388.test", false),
            (platform::Platform::Merlin, "386.13", false),
            (platform::Platform::Merlin, "3006", false),
            (platform::Platform::Asuswrt, "388", false),
        ] {
            let result = inventory(platform, |key| {
                Ok(match key {
                    "sw_mode" => "3",
                    "firmver" => "3.0.0.4",
                    "buildno" => build,
                    "productid" => "RT-AX88U",
                    "extendno" => "0",
                    "wl_ifnames" => "eth1 eth2",
                    "lan_ifnames" => "eth1 eth2 eth3",
                    _ => panic!("unexpected NVRAM key: {key}"),
                }
                .into())
            })
            .unwrap();
            assert_eq!(result["qualified"], qualified, "{platform:?} build {build}");
            assert_eq!(result["mode"], "ap");
        }
    }
}
