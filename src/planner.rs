//! Pure preview for moving one existing guest BSS onto an approved tagged VLAN.
use crate::transaction::Operation;
use crate::Result;
use serde_json::{json, Value};

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>> {
    value[key]
        .as_array()
        .ok_or_else(|| format!("missing {key}").into())
}

pub struct GuestPlan {
    pub slot: String,
    pub uplink: String,
    pub vlan: u16,
    pub bridge: String,
    pub tagged: String,
    pub operations: Vec<Operation>,
}

impl GuestPlan {
    // A transaction-specific name is assigned atomically by the kernel.
    // The preview's descriptive names are not used for actual writes.
    pub(crate) fn runtime_names(mut self, marker: &str) -> Result<Self> {
        let id = marker.strip_prefix("aethon-").ok_or("invalid marker")?;
        if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid marker".into());
        }
        self.bridge = format!("aeb{}", &id[..12]);
        self.tagged = format!("aev{}", &id[..12]);
        self.operations = operations(
            &self.slot,
            &self.uplink,
            self.vlan,
            &self.bridge,
            &self.tagged,
        );
        Ok(self)
    }
}

pub fn guest_vlan(observed: &Value, policy: &Value, slot: &str, vlan: u16) -> Result<Value> {
    let plan = prepare(observed, policy, slot, vlan)?;
    Ok(json!({
        "api":1,"previewOnly":true,"slot":plan.slot,"vlan":plan.vlan,"uplink":plan.uplink,
        "operations":plan.operations.iter().map(Operation::json).collect::<Vec<_>>(),
        "rollback":plan.operations.iter().rev().map(|operation| operation.inverse().json()).collect::<Vec<_>>(),
        "requiresHardwareVerification":["switch trunk permits VLAN","guest add-on ownership",
            "management path remains reachable","bidirectional forwarding and isolation",
            "IPv4 and IPv6 renewal","hardware acceleration and firmware restart"]
    }))
}

pub fn prepare(observed: &Value, policy: &Value, slot: &str, vlan: u16) -> Result<GuestPlan> {
    if observed["api"] != 1
        || observed["model"] != "RT-AX88U"
        || observed["firmwareBuild"] != "388.13"
        || observed["topology"]["complete"] != true
    {
        return Err("requires complete RT-AX88U 388.13 inventory".into());
    }
    if !matches!(
        slot,
        "wl0.1" | "wl0.2" | "wl0.3" | "wl1.1" | "wl1.2" | "wl1.3"
    ) {
        return Err("only guest BSS slots may be moved".into());
    }
    let management_vlan = policy["managementVlan"]
        .as_u64()
        .filter(|id| (1..=4094).contains(id))
        .ok_or("invalid management VLAN")?;
    if !(1..=4094).contains(&vlan) || u64::from(vlan) == management_vlan {
        return Err("invalid or protected VLAN".into());
    }
    let uplink = policy["uplink"]
        .as_str()
        .ok_or("explicit uplink required")?;
    if !uplink.strip_prefix("eth").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.len() <= 2 && suffix.bytes().all(|c| c.is_ascii_digit())
    }) || array(observed, "radios")?
        .iter()
        .any(|radio| radio == uplink)
    {
        return Err("uplink must be a locally approved non-wireless Ethernet interface".into());
    }
    if !array(policy, "guestAssignments")?
        .iter()
        .any(|grant| grant["slot"] == slot && grant["vlan"] == vlan)
    {
        return Err("slot-to-VLAN mapping is not locally approved".into());
    }
    let slots = array(observed, "ssidSlots")?;
    if slots
        .iter()
        .filter(|entry| {
            entry["slot"] == slot && entry["interface"] == slot && entry["enabled"] == true
        })
        .count()
        != 1
    {
        return Err("guest slot is missing, disabled or ambiguous".into());
    }
    let topology = &observed["topology"];
    let links = array(topology, "links")?;
    let bridges = array(topology, "bridges")?;
    let vlans = array(topology, "vlans")?;
    // Keep the existing br0 and native management uplink in place.
    if !links
        .iter()
        .any(|link| link["name"] == uplink && link["master"] == "br0" && link["carrier"] == true)
        || !links
            .iter()
            .any(|link| link["name"] == slot && link["master"] == "br0")
        || !bridges.iter().any(|bridge| {
            bridge["name"] == "br0"
                && bridge["members"].as_array().is_some_and(|members| {
                    members.iter().any(|name| name == slot)
                        && members.iter().any(|name| name == uplink)
                })
        })
    {
        return Err("guest or uplink topology is not confirmed".into());
    }
    let bridge = format!("aethon{vlan}");
    let tagged = format!("{uplink}.{vlan}");
    if links
        .iter()
        .any(|link| link["name"] == bridge || link["name"] == tagged)
        || vlans
            .iter()
            .any(|entry| entry["vlan"] == vlan && entry["parent"] == uplink)
    {
        return Err("destination VLAN or interface already exists; ownership unknown".into());
    }
    let operations = operations(slot, uplink, vlan, &bridge, &tagged);
    Ok(GuestPlan {
        slot: slot.into(),
        uplink: uplink.into(),
        vlan,
        bridge,
        tagged,
        operations,
    })
}

fn operations(slot: &str, uplink: &str, vlan: u16, bridge: &str, tagged: &str) -> Vec<Operation> {
    vec![
        Operation::CreateBridge(bridge.into()),
        Operation::CreateTagged {
            parent: uplink.into(),
            interface: tagged.into(),
            vlan,
        },
        Operation::Attach {
            bridge: bridge.into(),
            interface: tagged.into(),
        },
        Operation::Detach {
            bridge: "br0".into(),
            interface: slot.into(),
        },
        Operation::Attach {
            bridge: bridge.into(),
            interface: slot.into(),
        },
        Operation::Activate(tagged.into()),
        Operation::Activate(bridge.into()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Value, Value) {
        (
            serde_json::from_str(include_str!("../tests/fixtures/ax88u-inventory.json")).unwrap(),
            serde_json::from_str(include_str!("../tests/fixtures/ax88u-policy.json")).unwrap(),
        )
    }

    #[test]
    fn preview_and_protected_resources() {
        let (observed, policy) = fixture();
        let plan = guest_vlan(&observed, &policy, "wl0.1", 50).unwrap();
        assert_eq!(plan["previewOnly"], true);
        assert_eq!(
            plan["rollback"][3],
            json!({"kind":"attach","bridge":"br0","interface":"wl0.1"})
        );
        assert!(guest_vlan(&observed, &policy, "wl0.1", 30).is_err());
        assert!(guest_vlan(&observed, &policy, "wl0.1", 20).is_err());
        assert!(guest_vlan(&observed, &policy, "wl0", 50).is_err());
    }

    #[test]
    fn rejects_conflicts_and_unconfirmed_uplink() {
        let (mut observed, mut policy) = fixture();
        policy["uplink"] = json!("eth6");
        assert!(guest_vlan(&observed, &policy, "wl0.1", 50).is_err());
        policy["uplink"] = json!("eth0");
        observed["topology"]["vlans"] = json!([{"name":"eth0.50","parent":"eth0","vlan":50}]);
        assert!(guest_vlan(&observed, &policy, "wl0.1", 50).is_err());
    }
}
