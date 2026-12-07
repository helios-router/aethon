//! Typed transaction execution against a simulated topology.
//! The production agent has no firmware write backend.
use crate::{planner::GuestPlan, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub enum Operation {
    CreateBridge(String),
    CreateTagged {
        parent: String,
        interface: String,
        vlan: u16,
    },
    Attach {
        bridge: String,
        interface: String,
    },
    Detach {
        bridge: String,
        interface: String,
    },
    Activate(String),
    Deactivate(String),
    DeleteBridge(String),
    DeleteTagged {
        parent: String,
        interface: String,
        vlan: u16,
    },
}

impl Operation {
    pub fn json(&self) -> Value {
        match self {
            Self::CreateBridge(bridge) => json!({"kind":"createBridge","bridge":bridge}),
            Self::CreateTagged {
                parent,
                interface,
                vlan,
            } => {
                json!({"kind":"createTaggedInterface","parent":parent,"interface":interface,"vlan":vlan})
            }
            Self::Attach { bridge, interface } => {
                json!({"kind":"attach","bridge":bridge,"interface":interface})
            }
            Self::Detach { bridge, interface } => {
                json!({"kind":"detach","bridge":bridge,"interface":interface})
            }
            Self::Activate(interface) => json!({"kind":"activate","interface":interface}),
            Self::Deactivate(interface) => json!({"kind":"deactivate","interface":interface}),
            Self::DeleteBridge(bridge) => json!({"kind":"deleteOwnedBridge","bridge":bridge}),
            Self::DeleteTagged { interface, .. } => {
                json!({"kind":"deleteOwnedInterface","interface":interface})
            }
        }
    }

    pub(crate) fn inverse(&self) -> Self {
        match self {
            Self::CreateBridge(name) => Self::DeleteBridge(name.clone()),
            Self::CreateTagged {
                parent,
                interface,
                vlan,
            } => Self::DeleteTagged {
                parent: parent.clone(),
                interface: interface.clone(),
                vlan: *vlan,
            },
            Self::Attach { bridge, interface } => Self::Detach {
                bridge: bridge.clone(),
                interface: interface.clone(),
            },
            Self::Detach { bridge, interface } => Self::Attach {
                bridge: bridge.clone(),
                interface: interface.clone(),
            },
            Self::Activate(name) => Self::Deactivate(name.clone()),
            Self::Deactivate(name) => Self::Activate(name.clone()),
            Self::DeleteBridge(name) => Self::CreateBridge(name.clone()),
            Self::DeleteTagged {
                parent,
                interface,
                vlan,
            } => Self::CreateTagged {
                parent: parent.clone(),
                interface: interface.clone(),
                vlan: *vlan,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LinkKind {
    Existing,
    ExistingBridge,
    OwnedBridge,
    OwnedTagged { parent: String, vlan: u16 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    kind: LinkKind,
    master: Option<String>,
    active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Network(BTreeMap<String, Link>);

impl Network {
    fn from_inventory(observed: &Value) -> Result<Self> {
        let topology = &observed["topology"];
        let bridges = topology["bridges"].as_array().ok_or("missing bridges")?;
        let links = topology["links"].as_array().ok_or("missing links")?;
        let mut network = BTreeMap::new();
        for entry in links {
            let name = entry["name"].as_str().ok_or("missing interface name")?;
            let kind = if bridges.iter().any(|bridge| bridge["name"] == name) {
                LinkKind::ExistingBridge
            } else {
                LinkKind::Existing
            };
            let master = entry["master"].as_str().map(str::to_owned);
            if network
                .insert(
                    name.to_owned(),
                    Link {
                        kind,
                        master,
                        active: entry["carrier"] == true,
                    },
                )
                .is_some()
            {
                return Err("duplicate interface".into());
            }
        }
        Ok(Self(network))
    }

    fn insert(&mut self, name: &str, kind: LinkKind) -> Result<()> {
        if self.0.contains_key(name) {
            return Err("destination already exists".into());
        }
        self.0.insert(
            name.into(),
            Link {
                kind,
                master: None,
                active: false,
            },
        );
        Ok(())
    }

    fn link_mut(&mut self, name: &str) -> Result<&mut Link> {
        self.0
            .get_mut(name)
            .ok_or_else(|| "interface missing".into())
    }

    fn apply(&mut self, operation: &Operation) -> Result<()> {
        match operation {
            Operation::CreateBridge(name) => self.insert(name, LinkKind::OwnedBridge)?,
            Operation::CreateTagged {
                parent,
                interface,
                vlan,
            } => {
                if !self.0.contains_key(parent) {
                    return Err("missing uplink".into());
                }
                self.insert(
                    interface,
                    LinkKind::OwnedTagged {
                        parent: parent.clone(),
                        vlan: *vlan,
                    },
                )?;
            }
            Operation::Attach { bridge, interface } => {
                if !self.0.get(bridge).is_some_and(|link| {
                    matches!(link.kind, LinkKind::ExistingBridge | LinkKind::OwnedBridge)
                }) {
                    return Err("destination bridge missing".into());
                }
                let link = self.link_mut(interface)?;
                if link.master.is_some() {
                    return Err("interface already attached".into());
                }
                link.master = Some(bridge.clone());
            }
            Operation::Detach { bridge, interface } => {
                let link = self.link_mut(interface)?;
                if link.master.as_deref() != Some(bridge) {
                    return Err("bridge membership changed".into());
                }
                link.master = None;
            }
            Operation::Activate(name) | Operation::Deactivate(name) => {
                let link = self.link_mut(name)?;
                if !matches!(
                    link.kind,
                    LinkKind::OwnedBridge | LinkKind::OwnedTagged { .. }
                ) {
                    return Err("cannot change existing interface state".into());
                }
                link.active = matches!(operation, Operation::Activate(_));
            }
            Operation::DeleteBridge(name)
            | Operation::DeleteTagged {
                interface: name, ..
            } => {
                let expected = match operation {
                    Operation::DeleteBridge(_) => LinkKind::OwnedBridge,
                    Operation::DeleteTagged { parent, vlan, .. } => LinkKind::OwnedTagged {
                        parent: parent.clone(),
                        vlan: *vlan,
                    },
                    _ => unreachable!(),
                };
                if !self.0.get(name).is_some_and(|link| {
                    link.kind == expected && link.master.is_none() && !link.active
                }) || self
                    .0
                    .values()
                    .any(|link| link.master.as_deref() == Some(name))
                {
                    return Err("refusing to delete an unowned or in-use interface".into());
                }
                self.0.remove(name);
            }
        }
        Ok(())
    }

    fn verified(&self, plan: &GuestPlan) -> bool {
        let master = |name: &str| self.0.get(name).and_then(|link| link.master.as_deref());
        master(&plan.uplink) == Some("br0")
            && master(&plan.slot) == Some(&plan.bridge)
            && master(&plan.tagged) == Some(&plan.bridge)
            && self
                .0
                .get(&plan.bridge)
                .is_some_and(|link| link.active && link.kind == LinkKind::OwnedBridge)
            && self.0.get(&plan.tagged).is_some_and(|link| {
                link.active
                    && link.kind
                        == LinkKind::OwnedTagged {
                            parent: plan.uplink.clone(),
                            vlan: plan.vlan,
                        }
            })
    }
}

// Only the simulation uses this state machine. A firmware backend must
// independently read back each operation and durably journal rollback first.
struct Transaction {
    network: Network,
    inverse: Vec<Operation>,
    deadline: Option<u64>,
}

impl Transaction {
    fn stage(
        &mut self,
        plan: &GuestPlan,
        now: u64,
        timeout: u64,
        fail_at: Option<usize>,
    ) -> Result<()> {
        if self.deadline.is_some() || !self.inverse.is_empty() || timeout == 0 {
            return Err("transaction pending or invalid timeout".into());
        }
        self.deadline = Some(now.checked_add(timeout).ok_or("invalid deadline")?);
        for (index, op) in plan.operations.iter().enumerate() {
            let result = if fail_at == Some(index) {
                Err("injected failure".into())
            } else {
                self.network.apply(op)
            };
            if let Err(error) = result {
                self.rollback()?;
                return Err(error);
            }
            self.inverse.push(op.inverse());
        }
        if !self.network.verified(plan) {
            self.rollback()?;
            return Err("staged topology failed readback".into());
        }
        Ok(())
    }

    fn rollback(&mut self) -> Result<()> {
        while let Some(op) = self.inverse.last() {
            self.network.apply(op)?;
            self.inverse.pop();
        }
        self.deadline = None;
        Ok(())
    }

    fn expire(&mut self, now: u64) -> Result<bool> {
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            self.rollback()?;
            return Ok(true);
        }
        Ok(false)
    }

    fn confirm(&mut self, plan: &GuestPlan, now: u64, locally_authorized: bool) -> Result<()> {
        if self.expire(now)? || self.deadline.is_none() {
            return Err("transaction expired or absent".into());
        }
        if !locally_authorized || !self.network.verified(plan) {
            self.rollback()?;
            return Err("authorization or readback failed".into());
        }
        self.inverse.clear();
        self.deadline = None;
        Ok(())
    }
}

/// Run a complete transaction exercise without touching the host's network.
pub fn simulate(observed: &Value, plan: &GuestPlan) -> Result<Value> {
    let original = Network::from_inventory(observed)?;
    let mut tx = Transaction {
        network: original.clone(),
        inverse: Vec::new(),
        deadline: None,
    };
    for index in 0..plan.operations.len() {
        if tx.stage(plan, 0, 10, Some(index)).is_ok() || tx.network != original {
            return Err(format!("rollback did not restore topology at operation {index}").into());
        }
    }
    tx.stage(plan, 0, 10, None)?;
    if !tx.expire(10)? || tx.network != original {
        return Err("expired transaction did not restore topology".into());
    }
    tx.stage(plan, 0, 10, None)?;
    if tx.confirm(plan, 10, true).is_ok() || tx.network != original {
        return Err("expired confirmation did not restore topology".into());
    }
    tx.stage(plan, 0, 10, None)?;
    if tx.confirm(plan, 1, false).is_ok() || tx.network != original {
        return Err("revoked transaction did not restore topology".into());
    }
    tx.stage(plan, 0, 10, None)?;
    if tx.stage(plan, 1, 10, None).is_ok() {
        return Err("concurrent transaction accepted".into());
    }
    tx.confirm(plan, 1, true)?;
    Ok(
        json!({"simulation":true,"failureCases":plan.operations.len(),"timeoutRollback":true,"expiredConfirmationRejected":true,
        "revocationRollback":true,"concurrentStageRejected":true,"confirmed":tx.network.verified(plan)}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planner;

    #[test]
    fn exercises_every_stage_failure_and_recovery() {
        let observed =
            serde_json::from_str(include_str!("../tests/fixtures/ax88u-inventory.json")).unwrap();
        let policy =
            serde_json::from_str(include_str!("../tests/fixtures/ax88u-policy.json")).unwrap();
        let plan = planner::prepare(&observed, &policy, "wl0.1", 50).unwrap();
        let result = simulate(&observed, &plan).unwrap();
        assert_eq!(result["failureCases"], 7);
        assert_eq!(result["confirmed"], true);
    }
}
