//! Pure fuzz targets: no firmware calls, network sockets or filesystem writes.
use super::*;
use std::cell::Cell;

const TEST_TOKEN: &[u8] = b"aethon-fixture-only";

fn http(data: &[u8]) {
    let verifier = verifier(TEST_TOKEN);
    let called = Cell::new(false);
    let (code, body) = route(data, verifier.as_bytes(), || {
        called.set(true);
        Ok(json!({"wirelessClients":[]}))
    });
    assert!(matches!(code, 200 | 400 | 401 | 404 | 503));
    let mut headers = [httparse::EMPTY_HEADER; 24];
    let mut request = httparse::Request::new(&mut headers);
    let complete =
        matches!(request.parse(data), Ok(httparse::Status::Complete(n)) if n == data.len());
    if code == 200 || called.get() {
        assert!(complete);
        assert_eq!(request.method, Some("GET"));
        assert!(matches!(
            request.path,
            Some("/v1/capabilities" | "/v1/inventory" | "/v1/clients")
        ));
        let auth: Vec<_> = request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("authorization"))
            .collect();
        assert_eq!(auth.len(), 1);
        assert_eq!(auth[0].value, b"Bearer aethon-fixture-only");
        assert!(data.len() <= 8192);
        let lengths: Vec<_> = request
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case("content-length"))
            .collect();
        assert!(lengths.is_empty() || (lengths.len() == 1 && lengths[0].value == b"0"));
        assert!(!request
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("transfer-encoding")));
    }
    if called.get() {
        assert!(matches!(
            request.path,
            Some("/v1/inventory" | "/v1/clients")
        ));
    }
    if code == 200 && request.path == Some("/v1/capabilities") {
        assert_eq!(body["writeSupported"], false);
        assert_eq!(body["assignmentMethods"], json!([]));
    }
}

fn firmware(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(clients) = parse_associations(text) {
            let mut seen = std::collections::HashSet::new();
            for mac in clients {
                assert!(seen.insert(mac.clone()));
                assert_eq!(mac.len(), 17);
                assert!(mac.split(':').all(|octet| octet.len() == 2
                    && octet
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))));
            }
        }
        if let Ok(vlans) = topology::parse_vlans(text) {
            for vlan in vlans {
                assert!((1..=4094).contains(&vlan["vlan"].as_u64().unwrap()));
                assert!(!vlan["name"].as_str().unwrap().is_empty());
                assert!(!vlan["parent"].as_str().unwrap().is_empty());
            }
        }
    }
}

fn planner_input(data: &[u8]) {
    let observed: Value =
        serde_json::from_str(include_str!("../tests/fixtures/ax88u-inventory.json")).unwrap();
    let policy: Value =
        serde_json::from_str(include_str!("../tests/fixtures/ax88u-policy.json")).unwrap();
    let Ok(input) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let observed = input.get("observed").unwrap_or(&observed);
    let policy = input.get("policy").unwrap_or(&policy);
    let slot = input["slot"].as_str().unwrap_or("wl0.1");
    let vlan = input["vlan"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(50);
    if let Ok(plan) = planner::prepare(observed, policy, slot, vlan) {
        assert!(matches!(
            slot,
            "wl0.1" | "wl0.2" | "wl0.3" | "wl1.1" | "wl1.2" | "wl1.3"
        ));
        assert_ne!(u64::from(vlan), policy["managementVlan"].as_u64().unwrap());
        assert!(policy["guestAssignments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["slot"] == slot && g["vlan"] == vlan));
        for operation in &plan.operations {
            use transaction::Operation::*;
            match operation {
                Attach { interface, .. } | Detach { interface, .. } => {
                    assert!(interface == slot || interface == &plan.tagged)
                }
                Activate(name) | CreateBridge(name) => {
                    assert!(name == &plan.bridge || name == &plan.tagged)
                }
                CreateTagged {
                    parent,
                    interface,
                    vlan: id,
                } => {
                    assert_eq!(parent, &plan.uplink);
                    assert_eq!(interface, &plan.tagged);
                    assert_eq!(*id, vlan);
                }
                _ => panic!("unexpected destructive staging operation"),
            }
        }
        let _ = transaction::simulate(observed, &plan);
    }
}

fn journal_input(data: &[u8]) {
    let Ok(input) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let observed: Value =
        serde_json::from_str(include_str!("../tests/fixtures/ax88u-inventory.json")).unwrap();
    let policy: Value =
        serde_json::from_str(include_str!("../tests/fixtures/ax88u-policy.json")).unwrap();
    let mut journal = json!({
        "version": 1, "marker": "aethon-00000000000000000000000000000000",
        "observed": observed, "policy": policy, "slot": "wl0.1", "vlan": 50
    });
    if let Some(fields) = input.as_object() {
        for (key, value) in fields {
            journal[key] = value.clone();
        }
    } else {
        journal = input;
    }
    if let Ok(plan) = trial::fuzz_journal(&journal) {
        assert_eq!(journal["version"], 1);
        assert_eq!(plan.bridge.len(), 15);
        assert_eq!(plan.tagged.len(), 15);
        assert!(plan.bridge.starts_with("aeb") && plan.tagged.starts_with("aev"));
        assert_ne!(
            u64::from(plan.vlan),
            journal["policy"]["managementVlan"].as_u64().unwrap()
        );
        assert_eq!(plan.slot, journal["slot"].as_str().unwrap());
    }
}

fn dispatch(data: &[u8]) {
    if data.len() > 8192 {
        return;
    }
    let Some((&kind, data)) = data.split_first() else {
        return;
    };
    match kind.wrapping_sub(b'0') % 5 {
        0 => http(data),
        1 => {
            let mut request = b"GET ".to_vec();
            request.extend_from_slice(data);
            request.extend_from_slice(
                b" HTTP/1.1\r\nAuthorization: Bearer aethon-fixture-only\r\n\r\n",
            );
            http(&request);
        }
        2 => firmware(data),
        3 => planner_input(data),
        _ => journal_input(data),
    }
}

// SAFETY: libFuzzer provides a readable array of exactly size bytes for this call.
#[cfg(feature = "fuzzing")]
#[no_mangle]
pub unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    if size != 0 && !data.is_null() && size <= 8192 {
        dispatch(unsafe { std::slice::from_raw_parts(data, size) });
    }
    0
}

#[test]
fn deterministic_mutations() {
    for seed in [
        b"0GET /v1/inventory HTTP/1.1\r\nAuthorization: Bearer aethon-fixture-only\r\n\r\n"
            .as_slice(),
        b"1/v1/capabilities",
        b"2assoclist 02:00:00:00:00:01",
        b"3{\"slot\":\"wl0.1\",\"vlan\":50}",
        b"4{\"marker\":\"aethon-0123456789abcdef0123456789abcdef\"}",
    ] {
        dispatch(seed);
        for n in 0..seed.len() {
            let mut altered = seed.to_vec();
            for byte in [0, 10, 13, 32, 127, 255] {
                altered[n] = byte;
                dispatch(&altered);
            }
            dispatch(&seed[..n]);
        }
    }
}
