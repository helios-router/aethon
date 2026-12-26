//! Pure preview for moving one existing guest BSS onto an approved tagged VLAN,
//! either onto new owned links or onto the links an earlier assignment owns.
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
    /// When joining links an earlier assignment owns: that transaction's
    /// marker, which is their alias. Their bridge may then also hold other
    /// assigned guests, and this plan never creates or removes them.
    pub links: Option<String>,
    /// The other guests that may share the bridge: those assigned to the same
    /// links, and a pending join onto them.
    pub peers: Vec<String>,
}

/// The owned links of a VLAN, named after the marker of the transaction that
/// created them.
pub(crate) fn link_names(marker: &str) -> Result<(String, String)> {
    let id = marker.strip_prefix("aethon-").ok_or("invalid marker")?;
    if id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid marker".into());
    }
    Ok((format!("aeb{}", &id[..12]), format!("aev{}", &id[..12])))
}

impl GuestPlan {
    // A transaction-specific name is assigned atomically by the kernel.
    // The preview's descriptive names are not used for actual writes.
    pub(crate) fn runtime_names(mut self, marker: &str) -> Result<Self> {
        if self.links.is_some() {
            return Err("a joining plan keeps the existing link names".into());
        }
        (self.bridge, self.tagged) = link_names(marker)?;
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
    Ok(describe(&prepare(observed, policy, slot, vlan)?))
}

/// The preview a controller sees for a plan.
pub fn describe(plan: &GuestPlan) -> Value {
    json!({
        "api":1,"previewOnly":true,"slot":plan.slot,"vlan":plan.vlan,"uplink":plan.uplink,
        "operations":plan.operations.iter().map(Operation::json).collect::<Vec<_>>(),
        "rollback":plan.operations.iter().rev().map(|operation| operation.inverse().json()).collect::<Vec<_>>(),
        "joinsExistingVlan":plan.links.is_some(),
        "requiresHardwareVerification":["switch trunk permits VLAN","guest add-on ownership",
            "management path remains reachable","bidirectional forwarding and isolation",
            "IPv4 and IPv6 renewal","hardware acceleration and firmware restart"]
    })
}

/// Checks shared by both kinds of plan; returns the uplink.
fn common<'a>(observed: &Value, policy: &'a Value, slot: &str, vlan: u16) -> Result<&'a str> {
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
    Ok(uplink)
}

pub fn prepare(observed: &Value, policy: &Value, slot: &str, vlan: u16) -> Result<GuestPlan> {
    let uplink = common(observed, policy, slot, vlan)?;
    let topology = &observed["topology"];
    let links = array(topology, "links")?;
    let vlans = array(topology, "vlans")?;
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
        links: None,
        peers: Vec::new(),
    })
}

/// Moves `slot` onto the bridge that already carries `vlan`, created by the
/// assignment whose transaction marker is `owner`. Nothing is created.
pub fn prepare_join(
    observed: &Value,
    policy: &Value,
    slot: &str,
    vlan: u16,
    owner: &str,
) -> Result<GuestPlan> {
    let uplink = common(observed, policy, slot, vlan)?;
    let (bridge, tagged) = link_names(owner)?;
    let topology = &observed["topology"];
    let on_uplink: Vec<_> = array(topology, "vlans")?
        .iter()
        .filter(|entry| entry["vlan"] == vlan && entry["parent"] == uplink)
        .collect();
    let tagged_master = array(topology, "links")?
        .iter()
        .find(|link| link["name"] == tagged.as_str())
        .map(|link| &link["master"]);
    if on_uplink.len() != 1
        || on_uplink[0]["name"] != tagged.as_str()
        || tagged_master.is_none_or(|master| master != bridge.as_str())
        || !array(topology, "bridges")?
            .iter()
            .any(|entry| entry["name"] == bridge.as_str())
    {
        return Err("the VLAN's existing Aethon links are not in place".into());
    }
    let operations = vec![
        Operation::Detach {
            bridge: "br0".into(),
            interface: slot.into(),
        },
        Operation::Attach {
            bridge: bridge.clone(),
            interface: slot.into(),
        },
    ];
    Ok(GuestPlan {
        slot: slot.into(),
        uplink: uplink.into(),
        vlan,
        bridge,
        tagged,
        operations,
        links: Some(owner.into()),
        peers: Vec::new(),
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

    #[test]
    fn joining_moves_only_the_guest() {
        let (mut observed, policy) = fixture();
        let owner = "aethon-0123456789abcdef0123456789abcdef";
        // Nothing carries VLAN 50 yet: there is nothing to join.
        assert!(prepare_join(&observed, &policy, "wl0.1", 50, owner).is_err());
        let topology = &mut observed["topology"];
        topology["links"].as_array_mut().unwrap().extend([
            json!({"name":"aeb0123456789ab","master":null,"carrier":true}),
            json!({"name":"aev0123456789ab","master":"aeb0123456789ab","carrier":true}),
        ]);
        topology["bridges"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"aeb0123456789ab","members":["aev0123456789ab"]}));
        topology["vlans"] = json!([{"name":"aev0123456789ab","parent":"eth0","vlan":50}]);
        let plan = prepare_join(&observed, &policy, "wl0.1", 50, owner).unwrap();
        assert_eq!(
            plan.operations
                .iter()
                .map(Operation::json)
                .collect::<Vec<_>>(),
            [
                json!({"kind":"detach","bridge":"br0","interface":"wl0.1"}),
                json!({"kind":"attach","bridge":"aeb0123456789ab","interface":"wl0.1"}),
            ]
        );
        assert_eq!(describe(&plan)["joinsExistingVlan"], true);
        assert!(plan.runtime_names(owner).is_err());
        // A plan onto new links refuses the VLAN; a second tagged link on it,
        // or links of another transaction, refuse the join.
        assert!(prepare(&observed, &policy, "wl0.1", 50).is_err());
        let other = "aethon-fedcba9876543210fedcba9876543210";
        assert!(prepare_join(&observed, &policy, "wl0.1", 50, other).is_err());
        observed["topology"]["vlans"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"eth0.50","parent":"eth0","vlan":50}));
        assert!(prepare_join(&observed, &policy, "wl0.1", 50, owner).is_err());
    }
}
