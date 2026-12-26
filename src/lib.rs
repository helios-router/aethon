//! Router management agent. All firmware queries are local and fixed.
//! Asuswrt-Merlin 388 in AP mode is qualified; other platforms are untested
//! and read-only. A paired controller may stage and confirm guest SSID to
//! VLAN assignments only within grants the owner sets on the AP itself.
mod assign;
mod kernel;
mod planner;
mod platform;
mod setup;
mod topology;
mod transaction;
mod trial;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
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
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, token)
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

/// Everything the HTTP API can reach. `assign::Live` is the AP itself.
pub(crate) trait Agent {
    fn survey(&self) -> Result<Value>;
    fn capabilities(&self) -> Value;
    fn assignments(&self) -> Result<Value>;
    fn plan(&self, slot: &str, vlan: u16) -> Result<Value>;
    fn stage(&self, slot: &str, vlan: u16, seconds: u64) -> Result<Value>;
    fn transaction(&self, id: &str) -> Result<Option<Value>>;
    fn confirm(&self, id: &str) -> Result<Value>;
    fn rollback(&self, id: &str) -> Result<Value>;
    fn rename(&self, slot: &str, ssid: &str) -> Result<Value>;
}

impl Agent for assign::Live {
    fn survey(&self) -> Result<Value> {
        survey()
    }
    fn capabilities(&self) -> Value {
        assign::Live::capabilities(self)
    }
    fn assignments(&self) -> Result<Value> {
        assign::Live::assignments(self)
    }
    fn plan(&self, slot: &str, vlan: u16) -> Result<Value> {
        assign::Live::plan(self, slot, vlan)
    }
    fn stage(&self, slot: &str, vlan: u16, seconds: u64) -> Result<Value> {
        assign::Live::stage(self, slot, vlan, seconds)
    }
    fn transaction(&self, id: &str) -> Result<Option<Value>> {
        assign::Live::transaction(self, id)
    }
    fn confirm(&self, id: &str) -> Result<Value> {
        assign::Live::confirm(self, id)
    }
    fn rollback(&self, id: &str) -> Result<Value> {
        assign::Live::rollback(self, id)
    }
    fn rename(&self, slot: &str, ssid: &str) -> Result<Value> {
        assign::Live::rename(self, slot, ssid)
    }
}

/// Largest accepted request body; only small, typed JSON objects are sent.
const MAX_BODY: usize = 1024;

fn content_length(value: &[u8]) -> Option<usize> {
    std::str::from_utf8(value)
        .ok()
        .filter(|v| !v.is_empty() && v.len() <= 5 && v.bytes().all(|c| c.is_ascii_digit()))?
        .parse()
        .ok()
}

/// How many bytes the request in `data` needs, once its headers are in.
/// Only POST waits for a body; route() rejects a body on anything else.
fn request_length(data: &[u8]) -> Option<usize> {
    let mut fields = [httparse::EMPTY_HEADER; 24];
    let mut req = httparse::Request::new(&mut fields);
    match req.parse(data) {
        Ok(httparse::Status::Complete(head)) if req.method == Some("POST") => {
            let body = req
                .headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("content-length"))
                .and_then(|h| content_length(h.value))
                .unwrap_or(0);
            Some(head + body.min(MAX_BODY + 1))
        }
        Ok(httparse::Status::Complete(head)) => Some(head),
        Ok(httparse::Status::Partial) => None,
        Err(_) => Some(data.len()),
    }
}

/// A JSON object body with only `allowed` keys and every `required` one.
fn object(
    body: &[u8],
    allowed: &[&str],
    required: &[&str],
) -> Option<serde_json::Map<String, Value>> {
    let Value::Object(map) = serde_json::from_slice(body).ok()? else {
        return None;
    };
    if map.keys().any(|k| !allowed.contains(&k.as_str()))
        || required.iter().any(|k| !map.contains_key(*k))
    {
        return None;
    }
    Some(map)
}

fn assignment_body(body: &[u8], staging: bool) -> Option<(String, u16, u64)> {
    let keys: &[&str] = if staging {
        &["slot", "vlan", "seconds"]
    } else {
        &["slot", "vlan"]
    };
    let map = object(body, keys, keys)?;
    let slot = map["slot"]
        .as_str()
        .filter(|s| assign::GUEST_SLOTS.contains(s))?;
    let vlan = map["vlan"]
        .as_u64()
        .filter(|v| (1..=4094).contains(v))
        .and_then(|v| u16::try_from(v).ok())?;
    let seconds = if staging {
        map["seconds"].as_u64().filter(|s| (30..=300).contains(s))?
    } else {
        0
    };
    Some((slot.into(), vlan, seconds))
}

fn answer(result: Result<Value>) -> (u16, Value) {
    match result {
        Ok(value) => (200, value),
        Err(error) => match error.downcast_ref::<assign::Denied>() {
            Some(assign::Denied(code, message)) => (*code, json!({ "error": message })),
            None => (409, json!({ "error": error.to_string() })),
        },
    }
}

fn route(data: &[u8], token: &[u8], agent: &dyn Agent) -> (u16, Value) {
    if data.len() > 8192 {
        return (400, json!("invalid request"));
    }
    let mut fields = [httparse::EMPTY_HEADER; 24];
    let mut req = httparse::Request::new(&mut fields);
    let Ok(httparse::Status::Complete(head)) = req.parse(data) else {
        return (400, json!("invalid request"));
    };
    let body = &data[head..];
    let mut lengths = req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("content-length"));
    let length = match (lengths.next(), lengths.next()) {
        (None, _) => Some(0),
        (Some(h), None) => content_length(h.value),
        _ => None,
    };
    if length.is_none_or(|n| n != body.len() || n > MAX_BODY)
        || (req.method != Some("POST") && !body.is_empty())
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
    let (Some(method), Some(path)) = (req.method, req.path) else {
        return (400, json!("invalid request"));
    };
    let transaction = path.strip_prefix("/v1/transactions/").and_then(|rest| {
        let (id, action) = rest
            .split_once('/')
            .map_or((rest, None), |(i, a)| (i, Some(a)));
        let valid = id.strip_prefix("aethon-").is_some_and(|hex| {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        });
        valid.then_some((id, action))
    });
    let empty = body.is_empty() || object(body, &[], &[]).is_some();
    match (method, path, transaction) {
        ("GET", "/v1/capabilities", _) => (200, agent.capabilities()),
        ("GET", "/v1/inventory", _) => agent
            .survey()
            .map(|v| (200, v))
            .unwrap_or_else(|_| (503, json!("inventory unavailable"))),
        ("GET", "/v1/clients", _) => agent
            .survey()
            .map(|v| (200, v["wirelessClients"].clone()))
            .unwrap_or_else(|_| (503, json!("client inventory unavailable"))),
        ("GET", "/v1/assignments", _) => answer(agent.assignments()),
        ("POST", "/v1/assignments/plan", _) => match assignment_body(body, false) {
            Some((slot, vlan, _)) => answer(agent.plan(&slot, vlan)),
            None => (400, json!("expected {\"slot\",\"vlan\"}")),
        },
        ("POST", "/v1/assignments/stage", _) => match assignment_body(body, true) {
            Some((slot, vlan, seconds)) => answer(agent.stage(&slot, vlan, seconds)),
            None => (
                400,
                json!("expected {\"slot\",\"vlan\",\"seconds\":30-300}"),
            ),
        },
        ("POST", "/v1/ssids/rename", _) => {
            let rename = object(body, &["slot", "ssid"], &["slot", "ssid"]).and_then(|map| {
                let slot = map["slot"]
                    .as_str()
                    .filter(|s| assign::RENAMABLE.contains(s))?;
                let ssid = map["ssid"].as_str().filter(|s| assign::valid_ssid(s))?;
                Some((slot.to_owned(), ssid.to_owned()))
            });
            match rename {
                Some((slot, ssid)) => answer(agent.rename(&slot, &ssid)),
                None => (
                    400,
                    json!(format!(
                        "expected {{\"slot\",\"ssid\"}}: {}",
                        assign::SSID_RULE
                    )),
                ),
            }
        }
        ("GET", _, Some((id, None))) => match agent.transaction(id) {
            Ok(Some(status)) => (200, status),
            Ok(None) => (404, json!({"error":"unknown transaction"})),
            Err(e) => answer(Err(e)),
        },
        ("POST", _, Some((id, Some("confirm")))) if empty => answer(agent.confirm(id)),
        ("POST", _, Some((id, Some("rollback")))) if empty => answer(agent.rollback(id)),
        _ => (404, json!("unknown operation")),
    }
}

/// Re-applies confirmed assignments every few seconds, so a reboot or a
/// firmware wireless restart puts guests back on their VLAN. Logs changes.
fn reconcile_loop(dir: std::path::PathBuf) {
    // A reconcile bug must not leave the listener running without it:
    // exit, and the setup's supervisor restarts the whole agent.
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default(info);
        std::process::exit(70);
    }));
    let mut last = String::from(r#"{"assignments":[]}"#);
    loop {
        let report = match assign::reconcile(&dir) {
            Ok(report) => report.to_string(),
            Err(e) => format!("error: {e}"),
        };
        if report != last {
            // Never panic on a closed log pipe.
            let _ = writeln!(std::io::stderr(), "aethon: assignments: {report}");
            last = report;
        }
        std::thread::sleep(Duration::from_secs(3));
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
    agent: &dyn Agent,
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
        if request_length(&data).is_some_and(|n| data.len() >= n) {
            break;
        }
    }
    if data.len() > 8192 {
        let _ = writeln!(std::io::stderr(), "aethon: dropped an oversized request");
        return Ok(());
    }
    let (code, body) = route(&data, token, agent);
    // Audit every write attempt; the request line never carries a secret.
    if data.starts_with(b"POST ") {
        let line = data.split(|&b| b == b'\r').next().unwrap_or_default();
        let line: String = String::from_utf8_lossy(&line[..line.len().min(160)])
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        let _ = writeln!(std::io::stderr(), "aethon: write {line:?} -> {code} {body}");
    }
    // Writing gets its own short budget after the work, so a slow stage or a
    // request that used the whole read deadline still gets an answer.
    stream.sock.end = Instant::now() + Duration::from_secs(3);
    let body = body.to_string();
    write!(stream,"HTTP/1.1 {code} Response\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len())?;
    stream.flush()?;
    Ok(())
}

/// The rustls crypto provider for the setup listener and its tests.
///
/// aws-lc-rs offers the hybrid post-quantum X25519MLKEM768 key exchange first,
/// then P-384, X25519 and P-256 (rustls's default order), over TLS 1.2 and 1.3.
pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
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
    if a.first().is_some_and(|command| command == "grant") {
        return assign::grant(&a[1..]);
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
    if let [command, directory, id] = a.as_slice() {
        if command == "lab-confirm" {
            println!("{}", assign::confirm(Path::new(directory), id)?);
            return Ok(());
        }
    }
    #[cfg(feature = "lab")]
    if let [command, directory, seconds, vlan, slot] = a.as_slice() {
        if command == "lab-assign" {
            let (seconds, vlan) = (seconds.parse()?, vlan.parse()?);
            println!(
                "{}",
                trial::lab_assign(Path::new(directory), seconds, vlan, slot)?
            );
            return Ok(());
        }
    }
    #[cfg(feature = "lab")]
    if let [command, directory, seconds, vlan] = a.as_slice() {
        if command == "lab-assign" {
            let (seconds, vlan) = (seconds.parse()?, vlan.parse()?);
            println!(
                "{}",
                trial::lab_assign(Path::new(directory), seconds, vlan, "wl0.1")?
            );
            return Ok(());
        }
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
        [command, directory, flag, slot] if command == "revoke" && flag == "--ssid-name" => {
            return assign::revoke_rename(Path::new(directory), slot);
        }
        [command, directory, slot, vlan] if command == "revoke" => {
            return assign::revoke(Path::new(directory), slot, vlan.parse()?);
        }
        [command, directory, slot] if command == "unassign" => {
            return assign::unassign(Path::new(directory), slot);
        }
        [command, directory] if command == "reconcile" => {
            println!("{}", assign::reconcile(Path::new(directory))?);
            return Ok(());
        }
        [command, directory] if command == "assignments" => {
            println!("{}", assign::report(Path::new(directory))?);
            return Ok(());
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
        return Err("usage: aethon self-test | setup [--verifier HEX] [--replace] [--start] [--boot] DIRECTORY CONTROLLER_IP AP_IP[:PORT] | keygen NEW_DIRECTORY | grant DIRECTORY [--uplink IFACE] [--management-vlan ID] SLOT VLAN | grant DIRECTORY --ssid-name SLOT | revoke DIRECTORY SLOT VLAN | revoke DIRECTORY --ssid-name SLOT | unassign DIRECTORY SLOT | assignments DIRECTORY | reconcile DIRECTORY | plan-ssid INVENTORY POLICY SLOT VLAN | simulate-ssid INVENTORY POLICY SLOT VLAN | uplink-proof CONTROLLER_IP | trial-ssid STATE_DIR POLICY SLOT VLAN SECONDS | trial-status STATE_DIR | recover-ssid STATE_DIR | serve BIND_IP:PORT CONTROLLER_IP CERT_PEM KEY_PEM TOKEN_SHA256_FILE".into());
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
        ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, PrivateKeyDer::from_pem_file(&a[4])?)?,
    );
    let listener = TcpListener::bind(bind)?;
    // Assignment state lives beside the token, in the `aethon setup` directory.
    let dir = Path::new(&a[5])
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let agent = assign::Live {
        dir: dir.clone(),
        controller: match peer {
            IpAddr::V4(address) => Some(address),
            IpAddr::V6(_) => None,
        },
    };
    std::thread::spawn(move || reconcile_loop(dir));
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
        if let Err(e) = handle(sock, &config, token.as_bytes(), &agent) {
            eprintln!("aethon: connection from {from} failed: {e}");
        }
    }
}

#[cfg(any(test, feature = "fuzzing"))]
mod fuzzing;

/// An agent with no firmware behind it. `writes` stands for an AP with grants.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) struct Fixture {
    pub writes: bool,
    pub called: std::cell::Cell<Option<&'static str>>,
}

#[cfg(any(test, feature = "fuzzing"))]
impl Fixture {
    pub fn new(writes: bool) -> Self {
        Self {
            writes,
            called: std::cell::Cell::new(None),
        }
    }
    fn write(&self, name: &'static str) -> Result<Value> {
        self.called.set(Some(name));
        if self.writes {
            Ok(json!({ "fixture": name }))
        } else {
            Err(Box::new(assign::Denied(403, "no grants".into())))
        }
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl Agent for Fixture {
    fn survey(&self) -> Result<Value> {
        self.called.set(Some("survey"));
        Ok(json!({"wirelessClients":[]}))
    }
    fn capabilities(&self) -> Value {
        json!({"writeSupported":self.writes,"assignmentMethods":if self.writes { json!(["ssid"]) } else { json!([]) }})
    }
    fn assignments(&self) -> Result<Value> {
        self.called.set(Some("assignments"));
        Ok(json!({"assignments":[]}))
    }
    fn plan(&self, _: &str, _: u16) -> Result<Value> {
        self.write("plan")
    }
    fn stage(&self, _: &str, _: u16, _: u64) -> Result<Value> {
        self.write("stage")
    }
    fn transaction(&self, _: &str) -> Result<Option<Value>> {
        self.called.set(Some("transaction"));
        Ok(None)
    }
    fn confirm(&self, _: &str) -> Result<Value> {
        self.write("confirm")
    }
    fn rollback(&self, _: &str) -> Result<Value> {
        self.write("rollback")
    }
    fn rename(&self, _: &str, _: &str) -> Result<Value> {
        self.write("rename")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "aethon-0123456789abcdef0123456789abcdef";

    fn send(request: &str, agent: &Fixture) -> (u16, Value) {
        route(request.as_bytes(), verifier(b"secret").as_bytes(), agent)
    }

    fn post(path: &str, body: &str) -> String {
        format!(
            "POST {path} HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn auth_before_anything() {
        let agent = Fixture::new(true);
        for request in [
            "GET /v1/inventory HTTP/1.1\r\n\r\n".to_owned(),
            "GET /v1/assignments HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n".to_owned(),
            post(
                "/v1/assignments/stage",
                r#"{"slot":"wl0.1","vlan":40,"seconds":60}"#,
            )
            .replace("Bearer secret", "Bearer wrong"),
            post(&format!("/v1/transactions/{ID}/confirm"), "")
                .replace("Authorization: Bearer secret\r\n", ""),
        ] {
            assert_eq!(send(&request, &agent).0, 401, "{request}");
        }
        assert_eq!(agent.called.get(), None);
    }

    #[test]
    fn capabilities() {
        let request = "GET /v1/capabilities HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n";
        assert_eq!(send(request, &Fixture::new(false)).0, 200);
    }

    #[test]
    fn writes_need_grants_and_known_operations() {
        let token = verifier(b"secret");
        let agent = Fixture::new(false);
        for (method, path) in [
            ("POST", "/v1/grants"),
            ("POST", "/v1/assignments"),
            ("DELETE", "/v1/assignments/wl0.1"),
            ("PUT", "/v1/inventory"),
            ("DELETE", "/v1/inventory"),
            ("POST", "/v1/transactions/aethon-xyz/confirm"),
            ("POST", "/v1/transactions/../confirm"),
        ] {
            let request =
                format!("{method} {path} HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n");
            assert_eq!(
                route(request.as_bytes(), token.as_bytes(), &agent).0,
                404,
                "{method} {path}"
            );
        }
        let stage = post(
            "/v1/assignments/stage",
            r#"{"slot":"wl0.1","vlan":40,"seconds":60}"#,
        );
        assert_eq!(send(&stage, &agent).0, 403);
        assert_eq!(send(&stage, &Fixture::new(true)).0, 200);
    }

    #[test]
    fn write_bodies_are_typed_and_bounded() {
        let agent = Fixture::new(true);
        for body in [
            r#"{"slot":"wl0.1","vlan":40}"#,
            r#"{"slot":"wl0.1","vlan":40,"seconds":29}"#,
            r#"{"slot":"wl0.1","vlan":40,"seconds":301}"#,
            r#"{"slot":"wl0","vlan":40,"seconds":60}"#,
            r#"{"slot":"eth0","vlan":40,"seconds":60}"#,
            r#"{"slot":"wl0.1","vlan":4095,"seconds":60}"#,
            r#"{"slot":"wl0.1","vlan":"40","seconds":60}"#,
            r#"{"slot":"wl0.1","vlan":40,"seconds":60,"uplink":"eth1"}"#,
            r#"["wl0.1",40,60]"#,
            "not json",
        ] {
            let (code, _) = send(&post("/v1/assignments/stage", body), &agent);
            assert_eq!(code, 400, "{body}");
        }
        assert_eq!(agent.called.get(), None);
        let plan = post("/v1/assignments/plan", r#"{"slot":"wl1.1","vlan":50}"#);
        assert_eq!(send(&plan, &agent).0, 200);
        let big = format!(
            r#"{{"slot":"wl0.1","vlan":40,"seconds":60,"pad":"{}"}}"#,
            "x".repeat(2000)
        );
        assert_eq!(send(&post("/v1/assignments/stage", &big), &agent).0, 400);
        let confirm = format!("/v1/transactions/{ID}/confirm");
        assert_eq!(send(&post(&confirm, ""), &agent).0, 200);
        assert_eq!(send(&post(&confirm, "{}"), &agent).0, 200);
        assert_eq!(send(&post(&confirm, r#"{"force":true}"#), &agent).0, 404);
        // Short, long and duplicated framing.
        let short = post("/v1/assignments/plan", r#"{"slot":"wl1.1","vlan":50}"#)
            .replace("Length: 26", "Length: 40");
        assert_eq!(send(&short, &agent).0, 400);
        let twice = post(&confirm, "").replace(
            "Content-Length: 0\r\n",
            "Content-Length: 0\r\nContent-Length: 0\r\n",
        );
        assert_eq!(send(&twice, &agent).0, 400);
        let get_body = format!("GET /v1/transactions/{ID} HTTP/1.1\r\nAuthorization: Bearer secret\r\nContent-Length: 2\r\n\r\n{{}}");
        assert_eq!(send(&get_body, &agent).0, 400);
        let unknown =
            format!("GET /v1/transactions/{ID} HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n");
        assert_eq!(send(&unknown, &agent).0, 404);
    }

    #[test]
    fn rename_bodies_are_typed_and_bounded() {
        let agent = Fixture::new(true);
        for body in [
            r#"{"slot":"wl0.1"}"#.to_owned(),
            r#"{"slot":"eth0","ssid":"Home"}"#.to_owned(),
            r#"{"slot":"wl0.1","ssid":""}"#.to_owned(),
            format!(r#"{{"slot":"wl0.1","ssid":"{}"}}"#, "x".repeat(33)),
            r#"{"slot":"wl0.1","ssid":"line
break"}"#
                .to_owned(),
            r#"{"slot":"wl0.1","ssid":"Home","key":"secret"}"#.to_owned(),
            r#"{"slot":"wl0.1","ssid":7}"#.to_owned(),
        ] {
            assert_eq!(
                send(&post("/v1/ssids/rename", &body), &agent).0,
                400,
                "{body}"
            );
        }
        assert_eq!(agent.called.get(), None);
        let ok = post(
            "/v1/ssids/rename",
            r#"{"slot":"wl0","ssid":"Ripps Café 5G"}"#,
        );
        assert_eq!(send(&ok, &agent).0, 200);
        assert_eq!(send(&ok, &Fixture::new(false)).0, 403);
        let wide = format!(r#"{{"slot":"wl1.1","ssid":"{}"}}"#, "é".repeat(16));
        assert_eq!(send(&post("/v1/ssids/rename", &wide), &agent).0, 200);
    }

    #[test]
    fn requests_wait_only_for_post_bodies() {
        assert_eq!(request_length(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(
            request_length(b"GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\n"),
            Some(37)
        );
        assert_eq!(
            request_length(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\n"),
            Some(43)
        );
        assert_eq!(
            request_length(b"POST / HTTP/1.1\r\nContent-Length: 99999\r\n\r\n"),
            Some(42 + MAX_BODY + 1)
        );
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
