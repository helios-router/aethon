//! Read-only Merlin management agent. All firmware queries are local and fixed.
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener},
    os::unix::fs::MetadataExt,
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn inventory(mut get: impl FnMut(&str) -> Result<String>) -> Result<Value> {
    if get("sw_mode")? != "3" {
        return Err("AP mode required".into());
    }
    if get("firmver")? != "3.0.0.4" || get("buildno")? != "388" {
        return Err("388 firmware required".into());
    }
    Ok(
        json!({"api":1,"model":get("productid")?,"revision":get("extendno")?,
        "radios":get("wl_ifnames")?.split_whitespace().collect::<Vec<_>>(),
        "lanMembers":get("lan_ifnames")?.split_whitespace().collect::<Vec<_>>() }),
    )
}

fn survey() -> Result<Value> {
    inventory(|key| {
        let out = Command::new("/usr/sbin/nvram")
            .args(["get", key])
            .output()?;
        if !out.status.success() || out.stdout.len() > 4096 {
            return Err("nvram read failed".into());
        }
        Ok(String::from_utf8(out.stdout)?.trim_end().to_owned())
    })
}

fn verifier(token: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, token)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn route(data: &[u8], token: &[u8], read: impl FnOnce() -> Result<Value>) -> (u16, Value) {
    let mut fields = [httparse::EMPTY_HEADER; 24];
    let mut req = httparse::Request::new(&mut fields);
    if !matches!(req.parse(data),Ok(httparse::Status::Complete(n)) if n==data.len()) {
        return (400, json!("invalid request"));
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
        (Some("GET"), Some("/v1/capabilities")) => {
            (200, json!({"api":1,"permissions":["inventory:read"]}))
        }
        (Some("GET"), Some("/v1/inventory")) => read()
            .map(|v| (200, v))
            .unwrap_or_else(|_| (503, json!("inventory unavailable"))),
        _ => (404, json!("unknown operation")),
    }
}

fn private(path: &str) -> Result<()> {
    if fs::metadata(path)?.mode() & 0o077 != 0 {
        return Err("private file permissions must exclude group and other".into());
    }
    Ok(())
}

fn run() -> Result<()> {
    let a: Vec<_> = env::args().skip(1).collect();
    if a.as_slice() == ["self-test"] {
        println!("{}", survey()?);
        return Ok(());
    }
    if a.len() != 6 || a[0] != "serve" {
        return Err("usage: aethon self-test | serve BIND_IP:PORT CONTROLLER_IP CERT_PEM KEY_PEM TOKEN_SHA256_FILE".into());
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
    if token.len() != 64 || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected a lowercase SHA-256 token verifier".into());
    }
    let certs =
        CertificateDer::pem_file_iter(&a[3])?.collect::<std::result::Result<Vec<_>, _>>()?;
    let config = Arc::new(
        ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, PrivateKeyDer::from_pem_file(&a[4])?)?,
    );
    let listener = TcpListener::bind(bind)?;
    for sock in listener.incoming() {
        let sock = sock?;
        if sock.peer_addr()?.ip() != peer {
            continue;
        }
        sock.set_read_timeout(Some(Duration::from_secs(3)))?;
        sock.set_write_timeout(Some(Duration::from_secs(3)))?;
        let mut stream = StreamOwned::new(ServerConnection::new(config.clone())?, sock);
        let mut data = Vec::new();
        let mut buf = [0; 1024];
        let start = Instant::now();
        while data.len() < 8192 && start.elapsed() < Duration::from_secs(5) {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => data.extend_from_slice(&buf[..n]),
            }
            if data.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        if data.len() > 8192 {
            continue;
        }
        let (code, body) = route(&data, token.as_bytes(), survey);
        let body = body.to_string();
        let _=write!(stream,"HTTP/1.1 {code} Response\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",body.len());
        let _ = stream.flush();
    }
    Ok(())
}
fn main() -> io::Result<()> {
    run().map_err(|e| io::Error::other(e.to_string()))
}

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
    fn refuses_router() {
        assert!(inventory(|k| {
            assert_eq!(k, "sw_mode");
            Ok("1".into())
        })
        .is_err());
    }
}
