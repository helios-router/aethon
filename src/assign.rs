//! Owner-granted guest SSID to VLAN assignments that a paired controller may
//! stage and confirm over HTTPS.
//!
//! The owner grants slot and VLAN pairs locally (`aethon grant`). No HTTP path
//! can change grants, move a slot onto the management VLAN, move a slot back
//! to the management bridge, or touch a slot without a grant. Staging reuses
//! the journaled trial transaction and its independent rollback watchdog; the
//! controller confirms only after it has verified the new network. A confirmed
//! assignment is re-applied after reboots and wireless restarts. When it
//! cannot be, the guest BSS is kept down rather than left bridged into the
//! management LAN.
//!
//! Files, all private, in the `aethon setup` directory:
//! - `grants.json`: owner policy, in the planner's format.
//! - `assignments.json`: confirmed assignments and their owned link marker.
//! - `state/`: transaction journal, lock and watchdog state.
use crate::{
    kernel,
    planner::{self, GuestPlan},
    transaction::Operation,
    trial, Result,
};
use serde_json::{json, Value};
use std::{
    fmt,
    fs::{self, File},
    io,
    net::Ipv4Addr,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};

/// The journal of a local hardware trial (`aethon trial-ssid`).
const TRIAL_JOURNAL: &str = "/jffs/addons/aethon/trial/journal.json";

/// Minimum time between the end of one transaction and the next stage.
const COOLDOWN_SECONDS: u64 = 60;

/// Wi-Fi networks whose name the owner may let the controller change.
pub const RENAMABLE: [&str; 9] = [
    "wl0", "wl1", "wl2", "wl0.1", "wl0.2", "wl0.3", "wl1.1", "wl1.2", "wl1.3",
];

/// Firmware guest BSS slots. Main radios are never moved.
pub const GUEST_SLOTS: [&str; 6] = ["wl0.1", "wl0.2", "wl0.3", "wl1.1", "wl1.2", "wl1.3"];

/// A refusal with the HTTP status the controller should see.
#[derive(Debug)]
pub struct Denied(pub u16, pub String);

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.1)
    }
}

impl std::error::Error for Denied {}

fn denied<T>(code: u16, message: impl Into<String>) -> Result<T> {
    Err(Box::new(Denied(code, message.into())))
}

fn vlan_id(value: &Value) -> Option<u16> {
    value
        .as_u64()
        .filter(|id| (1..=4094).contains(id))
        .and_then(|id| u16::try_from(id).ok())
}

pub(crate) fn ethernet(name: &str) -> bool {
    name.strip_prefix("eth").is_some_and(|suffix| {
        !suffix.is_empty() && suffix.len() <= 2 && suffix.bytes().all(|c| c.is_ascii_digit())
    })
}

fn marker_id(marker: &str) -> Option<&str> {
    marker
        .strip_prefix("aethon-")
        .filter(|id| id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()))
}

fn not_found(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

fn read_private(path: &Path) -> Result<Option<Value>> {
    match fs::symlink_metadata(path) {
        Err(e) if not_found(&e) => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    trial::private(path, false)?;
    Ok(Some(serde_json::from_str(&fs::read_to_string(path)?)?))
}

fn directory(path: &Path) -> Result<PathBuf> {
    trial::private(path, true)?;
    Ok(path.canonicalize()?)
}

fn state_path(dir: &Path) -> PathBuf {
    dir.join("state")
}

/// The transaction directory, created on first write.
fn state(dir: &Path) -> Result<PathBuf> {
    let path = state_path(dir);
    if fs::symlink_metadata(&path).is_err() {
        fs::DirBuilder::new().mode(0o700).create(&path)?;
    }
    trial::private(&path, true)?;
    Ok(path)
}

// ---- grants ----

fn validate_grants(grants: &Value) -> Result<()> {
    let object = grants.as_object().ok_or("grants must be an object")?;
    if grants["version"] != 1
        || object.keys().any(|key| {
            !matches!(
                key.as_str(),
                "version" | "managementVlan" | "uplink" | "guestAssignments" | "ssidRename"
            )
        })
    {
        return Err("unsupported grants file".into());
    }
    let entries = grants["guestAssignments"]
        .as_array()
        .ok_or("missing guestAssignments")?;
    let renames = match grants.get("ssidRename") {
        None => &Vec::new(),
        Some(list) => list.as_array().ok_or("invalid ssidRename")?,
    };
    for (index, slot) in renames.iter().enumerate() {
        if !slot.as_str().is_some_and(|s| RENAMABLE.contains(&s)) || renames[..index].contains(slot)
        {
            return Err("invalid or duplicate SSID rename grant".into());
        }
    }
    // Uplink and management VLAN matter only to VLAN assignments.
    if entries.is_empty() && grants["managementVlan"].is_null() && grants["uplink"].is_null() {
        return Ok(());
    }
    let management = vlan_id(&grants["managementVlan"]).ok_or("invalid management VLAN")?;
    if !grants["uplink"].as_str().is_some_and(ethernet) {
        return Err("grant uplink must be an Ethernet interface such as eth0".into());
    }
    for (index, entry) in entries.iter().enumerate() {
        let valid = entry.as_object().is_some_and(|o| o.len() == 2)
            && entry["slot"]
                .as_str()
                .is_some_and(|slot| GUEST_SLOTS.contains(&slot))
            && vlan_id(&entry["vlan"]).is_some_and(|vlan| vlan != management);
        if !valid || entries[..index].contains(entry) {
            return Err("invalid or duplicate grant".into());
        }
    }
    Ok(())
}

pub fn load_grants(dir: &Path) -> Result<Option<Value>> {
    let Some(grants) = read_private(&dir.join("grants.json"))? else {
        return Ok(None);
    };
    validate_grants(&grants)?;
    Ok(Some(grants))
}

fn granted(grants: &Value, slot: &str, vlan: u16) -> bool {
    grants["guestAssignments"]
        .as_array()
        .is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| entry["slot"] == slot && entry["vlan"] == vlan)
        })
}

// ---- confirmed assignments ----

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assignment {
    pub slot: String,
    pub vlan: u16,
    pub uplink: String,
    /// The transaction that confirmed this assignment.
    pub marker: String,
    /// The transaction whose marker names and owns the VLAN's links: this
    /// one's own marker, or that of the assignment it joined.
    pub links: String,
}

impl Assignment {
    fn from_json(value: &Value) -> Result<Self> {
        let object = value.as_object().ok_or("invalid assignment")?;
        let slot = value["slot"].as_str().filter(|s| GUEST_SLOTS.contains(s));
        let uplink = value["uplink"].as_str().filter(|u| ethernet(u));
        let marker = value["marker"].as_str().filter(|m| marker_id(m).is_some());
        // Only an assignment that joined another's links records them.
        let (expected, links) = match value.get("links") {
            None => (4, marker),
            Some(links) => (
                5,
                links
                    .as_str()
                    .filter(|l| marker_id(l).is_some() && Some(*l) != marker),
            ),
        };
        match (
            object.len() == expected,
            slot,
            vlan_id(&value["vlan"]),
            uplink,
            marker,
            links,
        ) {
            (true, Some(slot), Some(vlan), Some(uplink), Some(marker), Some(links)) => Ok(Self {
                slot: slot.into(),
                vlan,
                uplink: uplink.into(),
                marker: marker.into(),
                links: links.into(),
            }),
            _ => Err("invalid assignment".into()),
        }
    }

    fn json(&self) -> Value {
        let mut entry =
            json!({"slot":self.slot,"vlan":self.vlan,"uplink":self.uplink,"marker":self.marker});
        if self.links != self.marker {
            entry["links"] = json!(self.links);
        }
        entry
    }

    /// Owned link names, derived from the marker that named them. The VLAN's
    /// bridge may also carry the other guests assigned to it.
    fn plan(&self) -> Result<GuestPlan> {
        let (bridge, tagged) = planner::link_names(&self.links)?;
        Ok(GuestPlan {
            slot: self.slot.clone(),
            uplink: self.uplink.clone(),
            vlan: self.vlan,
            bridge,
            tagged,
            operations: Vec::new(),
            links: Some(self.links.clone()),
            peers: Vec::new(),
        })
    }

    /// `plan` with the guests that may share its bridge.
    fn plan_in(&self, dir: &Path) -> Result<GuestPlan> {
        let mut plan = self.plan()?;
        plan.peers = link_peers(dir, &self.links, &self.slot)?;
        Ok(plan)
    }
}

pub fn load_assignments(dir: &Path) -> Result<Vec<Assignment>> {
    let Some(file) = read_private(&dir.join("assignments.json"))? else {
        return Ok(Vec::new());
    };
    if file["version"] != 1 || file.as_object().is_none_or(|o| o.len() != 2) {
        return Err("unsupported assignments file".into());
    }
    let list = file["assignments"]
        .as_array()
        .ok_or("missing assignments")?
        .iter()
        .map(Assignment::from_json)
        .collect::<Result<Vec<_>>>()?;
    // Guests on one VLAN share one set of links, and only they do.
    for (index, entry) in list.iter().enumerate() {
        if list[..index].iter().any(|e| {
            e.slot == entry.slot
                || e.marker == entry.marker
                || (e.vlan == entry.vlan) != (e.links == entry.links)
                || e.vlan == entry.vlan && e.uplink != entry.uplink
        }) {
            return Err("duplicate or inconsistent assignment".into());
        }
    }
    Ok(list)
}

/// The guests other than `slot` that may be in the bridge of `links`: those
/// confirmed onto it, and the guest of a pending join onto it.
pub(crate) fn link_peers(dir: &Path, links: &str, slot: &str) -> Result<Vec<String>> {
    let mut peers: Vec<String> = load_assignments(dir)?
        .into_iter()
        .filter(|a| a.links == links && a.slot != slot)
        .map(|a| a.slot)
        .collect();
    if let Some(journal) = trial::load(&state_path(dir))? {
        if journal["join"] == links {
            if let Some(pending) = journal["slot"].as_str().filter(|s| *s != slot) {
                peers.push(pending.into());
            }
        }
    }
    Ok(peers)
}

/// The marker of the links that already carry `vlan`, if any assignment
/// owns them; a new assignment to `vlan` joins them.
pub(crate) fn vlan_links(dir: &Path, vlan: u16) -> Result<Option<String>> {
    Ok(load_assignments(dir)?
        .into_iter()
        .find(|a| a.vlan == vlan)
        .map(|a| a.links))
}

fn save_assignments(dir: &Path, list: &[Assignment]) -> Result<()> {
    let file =
        json!({"version":1,"assignments":list.iter().map(Assignment::json).collect::<Vec<_>>()});
    trial::save_named(dir, "assignments.json", &file)
}

/// Whether a journal's transaction is already recorded as confirmed. The
/// journal lives in `<setup directory>/state`.
pub(crate) fn confirmed(state: &Path, journal: &Value) -> Result<bool> {
    let Some(dir) = state.parent() else {
        return Ok(false);
    };
    Ok(load_assignments(dir)?
        .iter()
        .any(|a| journal["marker"] == a.marker.as_str()))
}

// ---- reconcile ----

fn link<'a>(topology: &'a Value, name: &str) -> Option<&'a Value> {
    topology["links"]
        .as_array()?
        .iter()
        .find(|link| link["name"] == name)
}

fn master<'a>(topology: &'a Value, name: &str) -> Option<&'a str> {
    link(topology, name)?.get("master")?.as_str()
}

/// The operations that bring the kernel back to a confirmed assignment, in
/// order; empty when it is already in place. Refuses anything this
/// assignment does not own.
fn repair(
    plan: &GuestPlan,
    marker: &str,
    topology: &Value,
    alias: impl Fn(&str) -> Result<String>,
    up: impl Fn(&str) -> Result<bool>,
) -> Result<Vec<Operation>> {
    let (slot, bridge, tagged) = (&plan.slot, &plan.bridge, &plan.tagged);
    if link(topology, slot).is_none() {
        return Err(format!("{slot} is not present").into());
    }
    if master(topology, &plan.uplink) != Some("br0") {
        return Err(format!("uplink {} is not in br0", plan.uplink).into());
    }
    let has_bridge = link(topology, bridge).is_some();
    let has_tagged = link(topology, tagged).is_some();
    if has_bridge {
        let members = topology["bridges"]
            .as_array()
            .and_then(|bridges| bridges.iter().find(|b| b["name"] == bridge.as_str()))
            .and_then(|b| b["members"].as_array());
        // Other guests assigned to this VLAN share the bridge.
        if alias(bridge)? != marker
            || !members.is_some_and(|m| {
                m.iter().all(|n| {
                    n == slot.as_str()
                        || n == tagged.as_str()
                        || plan.peers.iter().any(|p| n == p.as_str())
                })
            })
        {
            return Err(format!("{bridge} is not owned by this assignment").into());
        }
    }
    if has_tagged
        && (alias(tagged)? != marker
            || !topology["vlans"].as_array().is_some_and(|vlans| {
                vlans.iter().any(|v| {
                    v["name"] == tagged.as_str()
                        && v["parent"] == plan.uplink.as_str()
                        && v["vlan"] == plan.vlan
                })
            }))
    {
        return Err(format!("{tagged} is not owned by this assignment").into());
    }
    match master(topology, slot) {
        None | Some("br0") => {}
        Some(owner) if owner == bridge => {}
        Some(owner) => {
            return Err(format!("{slot} is in {owner}, which Aethon does not own").into())
        }
    }
    if master(topology, tagged).is_some_and(|owner| owner != bridge) {
        return Err(format!("{tagged} has another owner").into());
    }
    let mut steps = Vec::new();
    if !has_bridge {
        steps.push(Operation::CreateBridge(bridge.clone()));
    }
    if !has_tagged {
        steps.push(Operation::CreateTagged {
            parent: plan.uplink.clone(),
            interface: tagged.clone(),
            vlan: plan.vlan,
        });
    }
    if !has_tagged || master(topology, tagged) != Some(bridge) {
        steps.push(Operation::Attach {
            bridge: bridge.clone(),
            interface: tagged.clone(),
        });
    }
    if master(topology, slot) == Some("br0") {
        steps.push(Operation::Detach {
            bridge: "br0".into(),
            interface: slot.clone(),
        });
    }
    if master(topology, slot) != Some(bridge) {
        steps.push(Operation::Attach {
            bridge: bridge.clone(),
            interface: slot.clone(),
        });
    }
    if !has_tagged || !up(tagged)? {
        steps.push(Operation::Activate(tagged.clone()));
    }
    if !has_bridge || !up(bridge)? {
        steps.push(Operation::Activate(bridge.clone()));
    }
    Ok(steps)
}

fn reconcile_one(
    dir: &Path,
    assignment: &Assignment,
    grants: Option<&Value>,
) -> Result<&'static str> {
    let plan = assignment.plan_in(dir)?;
    let marker = assignment.links.as_str();
    let topology = match kernel::topology() {
        Ok(topology) => topology,
        Err(e) => {
            // Unknown placement: keep the guest off the air until it is known.
            let _ = kernel::bss(&plan.slot, false);
            return Err(e);
        }
    };
    let in_management_lan = master(&topology, &plan.slot) == Some("br0");
    let allowed = grants
        .is_some_and(|g| granted(g, &plan.slot, plan.vlan) && g["uplink"] == plan.uplink.as_str());
    let steps = match (
        allowed,
        repair(&plan, marker, &topology, kernel::alias, kernel::admin_up),
    ) {
        (true, Ok(steps)) => steps,
        (allowed, result) => {
            // Never leave an assigned guest broadcasting into the management LAN.
            if in_management_lan {
                let _ = kernel::bss(&plan.slot, false);
            }
            return Err(match result {
                Err(e) if allowed => e,
                _ => "the grant for this assignment is missing".into(),
            });
        }
    };
    if steps.is_empty() {
        return Ok("active");
    }
    kernel::bss(&plan.slot, false)?;
    for operation in &steps {
        kernel::execute(operation, marker)?;
        trial::readback(&plan, marker, operation, &kernel::topology()?)?;
    }
    if !repair(
        &plan,
        marker,
        &kernel::topology()?,
        kernel::alias,
        kernel::admin_up,
    )?
    .is_empty()
    {
        return Err("reconcile readback failed".into());
    }
    if kernel::bss_enabled(&plan.slot) {
        kernel::bss(&plan.slot, true)?;
    }
    Ok("repaired")
}

/// Re-applies every confirmed assignment. Does nothing, and creates nothing,
/// when there are none. Fails closed: if the state cannot be read, every
/// assigned guest found in br0 is taken off the air.
pub fn reconcile(dir: &Path) -> Result<Value> {
    if fs::symlink_metadata(dir.join("assignments.json")).is_err() {
        return Ok(json!({"assignments":[]}));
    }
    reconcile_locked(dir).inspect_err(|_| {
        // Unreadable assignments (for example written by a newer version)
        // could cover any guest: keep every guest in br0 off the air.
        let slots: Vec<String> = match load_assignments(dir) {
            Ok(list) => list.into_iter().map(|a| a.slot).collect(),
            Err(_) => GUEST_SLOTS.iter().map(|s| s.to_string()).collect(),
        };
        let topology = kernel::topology().ok();
        for slot in slots {
            if topology
                .as_ref()
                .is_none_or(|t| master(t, &slot) == Some("br0"))
            {
                let _ = kernel::bss(&slot, false);
            }
        }
    })
}

fn reconcile_locked(dir: &Path) -> Result<Value> {
    let dir = directory(dir)?;
    let state = state(&dir)?;
    let _lock = trial::lock(&state)?;
    let list = load_assignments(&dir)?;
    // An unreadable grants file grants nothing.
    let (grants, grants_error) = match load_grants(&dir) {
        Ok(grants) => (grants, None),
        Err(e) => (None, Some(format!("grants unreadable: {e}"))),
    };
    let mut report = json!({});
    // A journal from before a reboot has no watchdog left; one already
    // confirmed only needs clearing. Both would block every later change.
    if let Some(journal) = trial::load(&state)? {
        if journal["kind"] == "assignment"
            && (journal["bootId"] != trial::boot_id()?.as_str() || confirmed(&state, &journal)?)
        {
            if let Err(e) = trial::rollback_locked(&state, &journal) {
                report["staleTransaction"] = json!(e.to_string());
            }
        }
    }
    let results: Vec<Value> = list
        .iter()
        .map(|a| match reconcile_one(&dir, a, grants.as_ref()) {
            Ok(outcome) => json!({"slot":a.slot,"vlan":a.vlan,"state":outcome}),
            Err(e) => {
                let error = grants_error.clone().unwrap_or_else(|| e.to_string());
                json!({"slot":a.slot,"vlan":a.vlan,"state":"error","error":error})
            }
        })
        .collect();
    report["assignments"] = json!(results);
    Ok(report)
}

/// Rechecks, under the transaction lock, that a stage is still granted and
/// does not collide with a confirmed assignment.
pub(crate) fn still_granted(
    state: &Path,
    policy: &Value,
    slot: &str,
    vlan: u16,
    join: Option<&str>,
) -> Result<()> {
    let dir = state.parent().ok_or("invalid state directory")?;
    let grants = load_grants(dir)?;
    if !grants.as_ref().is_some_and(|g| {
        granted(g, slot, vlan)
            && g["uplink"] == policy["uplink"]
            && g["managementVlan"] == policy["managementVlan"]
    }) {
        return denied(
            403,
            format!("{slot} to VLAN {vlan} is not granted on this AP"),
        );
    }
    if load_assignments(dir)?.iter().any(|a| a.slot == slot) {
        return denied(409, format!("{slot} already has an assignment"));
    }
    if vlan_links(dir, vlan)?.as_deref() != join {
        return denied(409, "the VLAN's assignments changed meanwhile; plan again");
    }
    Ok(())
}

/// A plan onto new links, or onto the links `join` names.
fn prepare(
    observed: &Value,
    grants: &Value,
    slot: &str,
    vlan: u16,
    join: &Option<String>,
) -> Result<GuestPlan> {
    match join {
        Some(owner) => planner::prepare_join(observed, grants, slot, vlan, owner),
        None => planner::prepare(observed, grants, slot, vlan),
    }
}

// ---- controller operations ----

/// What HTTP handlers may do on this AP. `None` when the setup directory has
/// no grants, which keeps the API read-only.
pub struct Live {
    pub dir: PathBuf,
    pub controller: Option<Ipv4Addr>,
}

impl Live {
    fn grants(&self) -> Result<Value> {
        match load_grants(&self.dir)? {
            Some(g)
                if g["guestAssignments"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty()) =>
            {
                Ok(g)
            }
            _ => denied(
                403,
                "no assignments are granted on this AP; run `aethon grant` on it",
            ),
        }
    }

    fn check(&self, slot: &str, vlan: u16) -> Result<(Value, Value)> {
        let grants = self.grants()?;
        if !granted(&grants, slot, vlan) {
            return denied(
                403,
                format!("{slot} to VLAN {vlan} is not granted on this AP"),
            );
        }
        if let Some(a) = load_assignments(&self.dir)?.iter().find(|a| a.slot == slot) {
            return denied(
                409,
                format!(
                    "{} is already assigned to VLAN {}; remove it on the AP with `aethon unassign`",
                    a.slot, a.vlan
                ),
            );
        }
        // Local trials use their own journal; never interleave with one.
        if fs::symlink_metadata(TRIAL_JOURNAL).is_ok() {
            return denied(409, "a local hardware trial is pending on this AP");
        }
        let observed = crate::survey()?;
        if observed["qualified"] != true {
            return denied(
                409,
                "assignments need a qualified AP (Asuswrt-Merlin 388 in AP mode)",
            );
        }
        Ok((grants, observed))
    }

    fn renamable(&self) -> Vec<Value> {
        load_grants(&self.dir)
            .ok()
            .flatten()
            .and_then(|g| g["ssidRename"].as_array().cloned())
            .unwrap_or_default()
    }

    pub fn capabilities(&self) -> Value {
        let grants = self.grants().ok();
        let assigns = grants.is_some() && self.controller.is_some();
        let renames = self.renamable();
        let mut permissions = vec!["inventory:read"];
        if assigns {
            permissions.extend(["assignment:plan", "assignment:apply", "assignment:rollback"]);
        }
        if !renames.is_empty() {
            permissions.push("ssid:rename");
        }
        json!({
            "api":1,
            "permissions": permissions,
            "assignmentMethods": if assigns { json!(["ssid"]) } else { json!([]) },
            "writeSupported": assigns || !renames.is_empty(),
            // Several guests may be assigned to one VLAN (for example both
            // bands of one network); they share its links.
            "sharedVlans": assigns,
            "ssidRename": renames,
            "clientDiscovery": true,
            "grants": grants.as_ref().map_or(json!([]), |g| g["guestAssignments"].clone()),
            "managementVlan": grants.as_ref().map_or(Value::Null, |g| g["managementVlan"].clone()),
        })
    }

    pub fn assignments(&self) -> Result<Value> {
        let grants = load_grants(&self.dir)?;
        let topology = kernel::topology().ok();
        let list: Vec<Value> = load_assignments(&self.dir)?
            .iter()
            .map(|a| {
                let mut entry = json!({"slot":a.slot,"vlan":a.vlan,"transaction":a.marker});
                let health = a.plan_in(&self.dir).and_then(|plan| {
                    let topology = topology.as_ref().ok_or("topology unavailable")?;
                    repair(&plan, &a.links, topology, kernel::alias, kernel::admin_up)
                });
                match health {
                    Ok(steps) if steps.is_empty() => entry["state"] = json!("active"),
                    Ok(_) => entry["state"] = json!("drift"),
                    Err(e) => {
                        entry["state"] = json!("error");
                        entry["error"] = json!(e.to_string());
                    }
                }
                entry
            })
            .collect();
        Ok(json!({
            "api":1,
            "grants": grants.as_ref().map_or(json!([]), |g| g["guestAssignments"].clone()),
            "managementVlan": grants.as_ref().map_or(Value::Null, |g| g["managementVlan"].clone()),
            "assignments": list,
            "pending": trial::status(&state_path(&self.dir))?,
        }))
    }

    pub fn plan(&self, slot: &str, vlan: u16) -> Result<Value> {
        let (grants, observed) = self.check(slot, vlan)?;
        let join = vlan_links(&self.dir, vlan)?;
        let mut preview = planner::describe(&prepare(&observed, &grants, slot, vlan, &join)?);
        let clients = &observed["wirelessClients"];
        preview["associatedClients"] = json!(clients["clients"].as_array().map_or(0, |list| list
            .iter()
            .filter(|c| c["interface"] == slot)
            .count()));
        preview["apIsolate"] = clients["interfaces"]
            .as_array()
            .and_then(|list| list.iter().find(|i| i["interface"] == slot))
            .map_or(Value::Null, |i| i["apIsolate"].clone());
        preview["conflicts"] = match kernel::guest_conflicts(slot) {
            Ok(()) => json!([]),
            Err(e) => json!([e.to_string()]),
        };
        preview["expectedDisconnect"] = json!(true);
        preview["previewOnly"] = json!(true);
        Ok(preview)
    }

    pub fn stage(&self, slot: &str, vlan: u16, seconds: u64) -> Result<Value> {
        let controller = self
            .controller
            .ok_or_else(|| Box::new(Denied(403, "assignments need an IPv4 controller".into())))?;
        cooldown(&state_path(&self.dir))?;
        let (grants, observed) = self.check(slot, vlan)?;
        let join = vlan_links(&self.dir, vlan)?;
        let plan = prepare(&observed, &grants, slot, vlan, &join)?;
        if kernel::uplink_proof(controller)?["uplink"] != plan.uplink.as_str() {
            return denied(
                409,
                "the controller is not reached through the granted uplink",
            );
        }
        let staged = trial::stage_prepared(
            &state(&self.dir)?,
            grants,
            observed,
            slot,
            vlan,
            seconds,
            trial::Kind::Assignment,
            join.as_deref(),
        )?;
        Ok(json!({
            "api":1,"transaction":staged["marker"],"slot":slot,"vlan":vlan,"uplink":staged["uplink"],
            "confirmWithinSeconds":staged["rollbackAfterSeconds"],"deadlineUptime":staged["deadlineUptime"],
        }))
    }

    pub fn transaction(&self, id: &str) -> Result<Option<Value>> {
        if load_assignments(&self.dir)?.iter().any(|a| a.marker == id) {
            return Ok(Some(
                json!({"transaction":id,"pending":false,"phase":"confirmed"}),
            ));
        }
        let status = trial::status(&state_path(&self.dir))?;
        if status["marker"] != id {
            return Ok(None);
        }
        Ok(Some(json!({
            "transaction":id,"pending":true,"phase":status["phase"],
            "remainingSeconds":status["remainingSeconds"],"watchdogRunning":status["watchdogRunning"],
        })))
    }

    pub fn confirm(&self, id: &str) -> Result<Value> {
        confirm(&self.dir, id)
    }

    /// Renames a granted Wi-Fi network. Every radio on the AP restarts.
    pub fn rename(&self, slot: &str, ssid: &str) -> Result<Value> {
        if !self.renamable().iter().any(|s| s == slot) {
            return denied(403, format!("renaming {slot} is not granted on this AP"));
        }
        if !valid_ssid(ssid) {
            return denied(400, SSID_RULE);
        }
        let observed = crate::survey()?;
        if observed["qualified"] != true {
            return denied(
                409,
                "renaming needs a qualified AP (Asuswrt-Merlin 388 in AP mode)",
            );
        }
        if !observed["ssidSlots"]
            .as_array()
            .is_some_and(|slots| slots.iter().any(|s| s["slot"] == slot))
        {
            return denied(409, format!("{slot} is not configured on this AP"));
        }
        let state = state(&self.dir)?;
        let _lock = trial::lock(&state)?;
        if trial::load(&state)?.is_some() || fs::symlink_metadata(TRIAL_JOURNAL).is_ok() {
            return denied(409, "a VLAN change is pending on this AP");
        }
        cooldown_locked(&state)?;
        // Record the change first, so a failed restart still counts.
        trial::save_named(&state, "rename.json", &json!({"uptime":trial::uptime()?}))?;
        kernel::rename_ssid(slot, ssid)?;
        Ok(json!({"slot":slot,"ssid":ssid,"restartingWireless":true}))
    }

    pub fn rollback(&self, id: &str) -> Result<Value> {
        let state = state(&self.dir)?;
        let _lock = trial::lock(&state)?;
        let Some(mut journal) = trial::load(&state)? else {
            return denied(404, "unknown transaction");
        };
        if journal["marker"] != id || journal["kind"] != "assignment" {
            return denied(404, "unknown transaction");
        }
        journal["phase"] = json!("rollback");
        trial::save_named(&state, "journal.json", &journal)?;
        trial::rollback_locked(&state, &journal)?;
        Ok(json!({"transaction":id,"rolledBack":true}))
    }
}

/// What an SSID must be: 1-32 bytes of UTF-8 that read the same everywhere
/// they are shown, starting and ending with a visible character.
pub(crate) const SSID_RULE: &str = "an SSID is 1-32 bytes of visible text: no control, invisible, \
direction or private-use characters, no spaces other than an ordinary one, and no space at \
either end";

/// Valid 802.11 network name for NVRAM. HeliOS applies the same rule
/// (`pkgs/aethon.py`); keep the two identical.
pub(crate) fn valid_ssid(ssid: &str) -> bool {
    (1..=32).contains(&ssid.len())
        && !ssid.starts_with(' ')
        && !ssid.ends_with(' ')
        && !ssid.chars().any(hidden)
}

/// Characters that do not show as themselves: controls, invisible and
/// direction formatting, look-alike spaces, fillers, variation selectors other
/// than the emoji one (U+FE0F), tag characters and private use.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00A0}' | '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}'
            | '\u{1680}' | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}'
            | '\u{2000}'..='\u{200F}' | '\u{2028}'..='\u{202F}' | '\u{205F}'..='\u{206F}'
            | '\u{3000}' | '\u{3164}' | '\u{E000}'..='\u{F8FF}' | '\u{FE00}'..='\u{FE0E}'
            | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}' | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}' | '\u{F0000}'..='\u{10FFFF}')
}

/// Each stage or rename disrupts the AP's clients; a controller cannot
/// repeat them back to back.
fn cooldown(state: &Path) -> Result<()> {
    if fs::symlink_metadata(state).is_err() {
        return Ok(());
    }
    let _lock = trial::lock(state)?;
    cooldown_locked(state)
}

fn cooldown_locked(state: &Path) -> Result<()> {
    let now = trial::uptime()?;
    // The watchdog records when the last transaction ended.
    let watchdog = read_private(&state.join("watchdog.json"))?.unwrap_or_default();
    let pending = fs::symlink_metadata(state.join("journal.json")).is_ok();
    let rename = read_private(&state.join("rename.json"))?.unwrap_or_default();
    for ended in [
        watchdog["uptime"].as_u64().filter(|_| !pending),
        rename["uptime"].as_u64(),
    ]
    .into_iter()
    .flatten()
    {
        if now >= ended && now - ended < COOLDOWN_SECONDS {
            return denied(
                429,
                format!(
                    "wait {}s before another change",
                    COOLDOWN_SECONDS - (now - ended)
                ),
            );
        }
    }
    Ok(())
}

/// Makes a pending assignment permanent. The grant must still exist and the
/// staged topology must still read back exactly as staged.
pub fn confirm(dir: &Path, id: &str) -> Result<Value> {
    let state = state(dir)?;
    let _lock = trial::lock(&state)?;
    let mut list = load_assignments(dir)?;
    let journal = match trial::load(&state)? {
        Some(journal) if journal["marker"] == id => journal,
        _ if list.iter().any(|a| a.marker == id) => {
            return Ok(json!({"transaction":id,"confirmed":true}));
        }
        _ => return denied(404, "unknown transaction"),
    };
    if journal["kind"] != "assignment" {
        return denied(404, "unknown transaction");
    }
    let deadline = journal["deadline"].as_u64().ok_or("missing deadline")?;
    if journal["phase"] != "pending"
        || journal["bootId"] != trial::boot_id()?
        || trial::uptime()? >= deadline
    {
        return denied(
            409,
            "the transaction is no longer pending; it is being rolled back",
        );
    }
    let plan = trial::plan_from(&journal)?;
    let grants = load_grants(dir)?;
    if !grants
        .as_ref()
        .is_some_and(|g| granted(g, &plan.slot, plan.vlan) && g["uplink"] == plan.uplink.as_str())
    {
        return denied(
            403,
            "the grant was revoked on the AP; the change will be rolled back",
        );
    }
    if list.iter().any(|a| a.slot == plan.slot) {
        return denied(409, format!("{} already has an assignment", plan.slot));
    }
    if vlan_links(dir, plan.vlan)? != plan.links {
        return denied(
            409,
            "the VLAN's assignments changed; the change will be rolled back",
        );
    }
    let mut plan = plan;
    if let Some(owner) = plan.links.clone() {
        plan.peers = link_peers(dir, &owner, &plan.slot)?;
    }
    trial::final_readback(&plan, &journal)?;
    list.push(Assignment {
        slot: plan.slot.clone(),
        vlan: plan.vlan,
        uplink: plan.uplink.clone(),
        marker: id.into(),
        links: plan.links.clone().unwrap_or_else(|| id.into()),
    });
    save_assignments(dir, &list)?;
    // The watchdog stops once the journal is gone.
    fs::remove_file(state.join("journal.json"))?;
    File::open(&state)?.sync_all()?;
    Ok(json!({"transaction":id,"confirmed":true,"slot":plan.slot,"vlan":plan.vlan}))
}

// ---- local commands ----

const GRANT_USAGE: &str =
    "usage: aethon grant DIRECTORY [--uplink IFACE] [--management-vlan ID] SLOT VLAN | grant DIRECTORY --ssid-name SLOT";

/// Adds or removes one slot from the SSID rename grants.
fn change_rename_grant(dir: &Path, slot: &str, allow: bool) -> Result<()> {
    if !RENAMABLE.contains(&slot) {
        return Err(format!("{slot} is not a Wi-Fi network slot").into());
    }
    let dir = directory(dir)?;
    let state = state(&dir)?;
    let _lock = trial::lock(&state)?;
    let mut grants = load_grants(&dir)?.unwrap_or_else(
        || json!({"version":1,"managementVlan":null,"uplink":null,"guestAssignments":[]}),
    );
    let mut list: Vec<Value> = grants["ssidRename"].as_array().cloned().unwrap_or_default();
    let present = list.iter().any(|s| s == slot);
    match (allow, present) {
        (true, false) => list.push(json!(slot)),
        (false, true) => list.retain(|s| s != slot),
        (false, false) => return Err(format!("renaming {slot} is not granted").into()),
        (true, true) => {}
    }
    grants["ssidRename"] = json!(list);
    save_grants(&dir, grants)?;
    if allow {
        println!("Granted: the controller may rename the Wi-Fi network on {slot} (restarting this AP's wireless).");
    } else {
        println!("Revoked renaming {slot}.");
    }
    Ok(())
}

/// Saves grants, or removes the file once nothing is granted.
fn save_grants(dir: &Path, mut grants: Value) -> Result<()> {
    let empty = |key: &str| grants[key].as_array().is_none_or(|a| a.is_empty());
    if empty("guestAssignments") && empty("ssidRename") {
        match fs::remove_file(dir.join("grants.json")) {
            Err(e) if !not_found(&e) => return Err(e.into()),
            _ => {}
        }
        File::open(dir)?.sync_all()?;
        return Ok(());
    }
    if empty("guestAssignments") {
        grants["uplink"] = Value::Null;
        grants["managementVlan"] = Value::Null;
    }
    validate_grants(&grants)?;
    trial::save_named(dir, "grants.json", &grants)
}

/// `aethon grant`: lets the paired controller assign SLOT to VLAN.
pub fn grant(args: &[String]) -> Result<()> {
    let mut uplink = None;
    let mut management = None;
    let mut rename = None;
    let mut positional = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--ssid-name" => rename = Some(args.next().ok_or(GRANT_USAGE)?.clone()),
            "--uplink" => uplink = Some(args.next().ok_or(GRANT_USAGE)?.clone()),
            "--management-vlan" => {
                management = Some(args.next().ok_or(GRANT_USAGE)?.parse::<u16>()?)
            }
            _ if arg.starts_with('-') => return Err(GRANT_USAGE.into()),
            _ => positional.push(arg.clone()),
        }
    }
    if let Some(slot) = rename {
        let ([dir], None, None) = (positional.as_slice(), &uplink, management) else {
            return Err(GRANT_USAGE.into());
        };
        return change_rename_grant(Path::new(dir), &slot, true);
    }
    let [dir, slot, vlan] = positional.as_slice() else {
        return Err(GRANT_USAGE.into());
    };
    let vlan: u16 = vlan.parse()?;
    let dir = directory(Path::new(dir))?;
    let state = state(&dir)?;
    let _lock = trial::lock(&state)?;
    let mut grants = load_grants(&dir)?.unwrap_or_else(
        || json!({"version":1,"managementVlan":null,"uplink":null,"guestAssignments":[]}),
    );
    for (key, value) in [
        ("uplink", uplink.map(Value::from)),
        ("managementVlan", management.map(Value::from)),
    ] {
        if let Some(value) = value {
            if !grants[key].is_null() && grants[key] != value {
                return Err(format!(
                    "existing grants use {key} {}; revoke them all to change it",
                    grants[key]
                )
                .into());
            }
            grants[key] = value;
        }
    }
    if grants["uplink"].is_null() || grants["managementVlan"].is_null() {
        return Err("the first grant needs --uplink and --management-vlan".into());
    }
    let entry = json!({"slot":slot,"vlan":vlan});
    let entries = grants["guestAssignments"]
        .as_array_mut()
        .ok_or("invalid grants")?;
    if !entries.contains(&entry) {
        entries.push(entry);
    }
    validate_grants(&grants)?;
    trial::save_named(&dir, "grants.json", &grants)?;
    println!(
        "Granted: the controller may move {slot} onto VLAN {vlan} through {} (management VLAN {} stays protected).",
        grants["uplink"].as_str().unwrap_or_default(),
        grants["managementVlan"]
    );
    Ok(())
}

/// `aethon revoke`: removes a grant that no confirmed assignment uses.
pub fn revoke(dir: &Path, slot: &str, vlan: u16) -> Result<()> {
    let dir = directory(dir)?;
    let state = state(&dir)?;
    let _lock = trial::lock(&state)?;
    if load_assignments(&dir)?
        .iter()
        .any(|a| a.slot == slot && a.vlan == vlan)
    {
        return Err(format!(
            "{slot} is assigned to VLAN {vlan}; run `aethon unassign {} {slot}` first",
            dir.display()
        )
        .into());
    }
    let Some(mut grants) = load_grants(&dir)? else {
        return Err("no grants on this AP".into());
    };
    // Revoking stops a pending change under this grant right away.
    if let Some(mut journal) = trial::load(&state)? {
        if journal["kind"] == "assignment" && journal["slot"] == slot && journal["vlan"] == vlan {
            journal["phase"] = json!("rollback");
            trial::save_named(&state, "journal.json", &journal)?;
            trial::rollback_locked(&state, &journal)?;
            println!("Rolled back the pending change of {slot} to VLAN {vlan}.");
        }
    }
    let entries = grants["guestAssignments"]
        .as_array_mut()
        .ok_or("invalid grants")?;
    let before = entries.len();
    entries.retain(|e| !(e["slot"] == slot && e["vlan"] == vlan));
    if entries.len() == before {
        return Err(format!("{slot} to VLAN {vlan} is not granted").into());
    }
    save_grants(&dir, grants)?;
    println!("Revoked {slot} to VLAN {vlan}.");
    Ok(())
}

/// `aethon revoke DIRECTORY --ssid-name SLOT`.
pub fn revoke_rename(dir: &Path, slot: &str) -> Result<()> {
    change_rename_grant(dir, slot, false)
}

/// `aethon unassign`: returns a confirmed assignment's slot to br0 and, once
/// no other guest uses them, removes the VLAN's links. Local only: over HTTP
/// this would let a controller move a guest onto the management LAN.
pub fn unassign(dir: &Path, slot: &str) -> Result<()> {
    let dir = directory(dir)?;
    let state = state(&dir)?;
    let _lock = trial::lock(&state)?;
    let mut list = load_assignments(&dir)?;
    let index = list
        .iter()
        .position(|a| a.slot == slot)
        .ok_or_else(|| format!("{slot} has no assignment"))?;
    // A pending change may be joining these links; let it finish first.
    if trial::load(&state)?.is_some() {
        return Err(format!(
            "a change is pending on this AP; wait for it, or roll it back with `aethon recover-ssid {}`",
            state.display()
        )
        .into());
    }
    let assignment = list[index].clone();
    let plan = assignment.plan()?;
    let marker = assignment.links.as_str();
    // Other guests on the VLAN keep its links.
    let shared = list
        .iter()
        .any(|a| a.slot != slot && a.links == assignment.links);
    let run = |operation: Operation| -> Result<()> {
        kernel::execute(&operation, marker)?;
        trial::readback(&plan, marker, &operation, &kernel::topology()?)
    };
    let topology = kernel::topology()?;
    for name in [&plan.bridge, &plan.tagged] {
        if link(&topology, name).is_some() && kernel::alias(name)? != marker {
            return Err(format!("{name} is not owned by this assignment").into());
        }
    }
    if link(&topology, slot).is_some() {
        kernel::bss(slot, false)?;
    }
    for name in [&plan.bridge, &plan.tagged] {
        if !shared && link(&kernel::topology()?, name).is_some() && kernel::admin_up(name)? {
            run(Operation::Deactivate(name.clone()))?;
        }
    }
    let current = kernel::topology()?;
    if link(&current, slot).is_some() {
        match master(&current, slot) {
            Some("br0") => {}
            Some(owner) if owner == plan.bridge => {
                run(Operation::Detach {
                    bridge: plan.bridge.clone(),
                    interface: slot.into(),
                })?;
                run(Operation::Attach {
                    bridge: "br0".into(),
                    interface: slot.into(),
                })?;
            }
            None => run(Operation::Attach {
                bridge: "br0".into(),
                interface: slot.into(),
            })?,
            Some(owner) => return Err(format!("{slot} is in {owner}; not changing it").into()),
        }
    }
    let current = kernel::topology()?;
    if !shared && link(&current, &plan.tagged).is_some() {
        if master(&current, &plan.tagged) == Some(plan.bridge.as_str()) {
            run(Operation::Detach {
                bridge: plan.bridge.clone(),
                interface: plan.tagged.clone(),
            })?;
        }
        run(Operation::DeleteTagged {
            parent: plan.uplink.clone(),
            interface: plan.tagged.clone(),
            vlan: plan.vlan,
        })?;
    }
    if !shared && link(&kernel::topology()?, &plan.bridge).is_some() {
        run(Operation::DeleteBridge(plan.bridge.clone()))?;
    }
    list.remove(index);
    save_assignments(&dir, &list)?;
    if link(&kernel::topology()?, slot).is_some() && kernel::bss_enabled(slot) {
        kernel::bss(slot, true)?;
    }
    if shared {
        println!(
            "{slot} is back on br0; VLAN {} stays in place for its other guests.",
            plan.vlan
        );
    } else {
        println!(
            "{slot} is back on br0 and its VLAN {} links are removed.",
            plan.vlan
        );
    }
    Ok(())
}

/// `aethon assignments`: grants, confirmed assignments and any pending change.
pub fn report(dir: &Path) -> Result<Value> {
    Live {
        dir: directory(dir)?,
        controller: None,
    }
    .assignments()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARKER: &str = "aethon-0123456789abcdef0123456789abcdef";

    fn assignment() -> Assignment {
        Assignment {
            slot: "wl0.1".into(),
            vlan: 40,
            uplink: "eth0".into(),
            marker: MARKER.into(),
            links: MARKER.into(),
        }
    }

    const JOINED: &str = "aethon-fedcba9876543210fedcba9876543210";

    /// wl1.1 joined wl0.1's VLAN 40 links.
    fn joined() -> Assignment {
        Assignment {
            slot: "wl1.1".into(),
            marker: JOINED.into(),
            ..assignment()
        }
    }

    fn topology(slot_master: Option<&str>, owned: bool) -> Value {
        let mut links = vec![
            json!({"name":"br0","master":null,"carrier":true}),
            json!({"name":"eth0","master":"br0","carrier":true}),
            json!({"name":"wl0.1","master":slot_master,"carrier":true}),
        ];
        let mut bridges = vec![json!({"name":"br0","members":["eth0"]})];
        let mut vlans = vec![];
        if owned {
            links.push(json!({"name":"aeb0123456789ab","master":null,"carrier":true}));
            links.push(json!({"name":"aev0123456789ab","master":"aeb0123456789ab","carrier":true}));
            let mut members = vec![json!("aev0123456789ab")];
            if slot_master == Some("aeb0123456789ab") {
                members.push(json!("wl0.1"));
            }
            bridges.push(json!({"name":"aeb0123456789ab","members":members}));
            vlans.push(json!({"name":"aev0123456789ab","parent":"eth0","vlan":40}));
        }
        json!({"complete":true,"links":links,"bridges":bridges,"vlans":vlans})
    }

    fn ours(_: &str) -> Result<String> {
        Ok(MARKER.into())
    }

    fn up(_: &str) -> Result<bool> {
        Ok(true)
    }

    fn kinds(steps: &[Operation]) -> Vec<String> {
        steps
            .iter()
            .map(|op| op.json()["kind"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn healthy_assignment_needs_nothing() {
        let plan = assignment().plan().unwrap();
        let topology = topology(Some("aeb0123456789ab"), true);
        assert!(repair(&plan, MARKER, &topology, ours, up)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn wireless_restart_moves_the_guest_back() {
        // Firmware put the guest back into br0 but left Aethon's links.
        let plan = assignment().plan().unwrap();
        let steps = repair(&plan, MARKER, &topology(Some("br0"), true), ours, up).unwrap();
        assert_eq!(
            steps.iter().map(Operation::json).collect::<Vec<_>>(),
            [
                json!({"kind":"detach","bridge":"br0","interface":"wl0.1"}),
                json!({"kind":"attach","bridge":"aeb0123456789ab","interface":"wl0.1"}),
            ]
        );
    }

    #[test]
    fn reboot_rebuilds_the_owned_links() {
        let plan = assignment().plan().unwrap();
        let steps = repair(&plan, MARKER, &topology(Some("br0"), false), ours, up).unwrap();
        assert_eq!(
            kinds(&steps),
            [
                "createBridge",
                "createTaggedInterface",
                "attach",
                "detach",
                "attach",
                "activate",
                "activate"
            ]
        );
    }

    #[test]
    fn reconcile_refuses_what_it_does_not_own() {
        let plan = assignment().plan().unwrap();
        // The owner's manual bridge, another add-on's links, a missing slot.
        assert!(repair(&plan, MARKER, &topology(Some("br40"), false), ours, up).is_err());
        let foreign = |_: &str| -> Result<String> { Ok(String::new()) };
        assert!(repair(&plan, MARKER, &topology(Some("br0"), true), foreign, up).is_err());
        let mut gone = topology(Some("br0"), false);
        gone["links"]
            .as_array_mut()
            .unwrap()
            .retain(|l| l["name"] != "wl0.1");
        assert!(repair(&plan, MARKER, &gone, ours, up).is_err());
        let mut moved = topology(Some("br0"), false);
        moved["links"][1]["master"] = json!(null);
        assert!(repair(&plan, MARKER, &moved, ours, up).is_err());
    }

    #[test]
    fn grants_are_strict() {
        let good = json!({"version":1,"managementVlan":30,"uplink":"eth0",
            "guestAssignments":[{"slot":"wl0.1","vlan":40}]});
        assert!(validate_grants(&good).is_ok());
        for (key, value) in [
            ("managementVlan", json!(0)),
            ("uplink", json!("wl0.1")),
            ("uplink", json!("br0")),
            ("guestAssignments", json!([{"slot":"wl0.1","vlan":30}])),
            ("guestAssignments", json!([{"slot":"wl0","vlan":40}])),
            ("guestAssignments", json!([{"slot":"wl0.1","vlan":4095}])),
            (
                "guestAssignments",
                json!([{"slot":"wl0.1","vlan":40,"x":1}]),
            ),
            (
                "guestAssignments",
                json!([{"slot":"wl0.1","vlan":40},{"slot":"wl0.1","vlan":40}]),
            ),
            ("extra", json!(true)),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(validate_grants(&bad).is_err(), "{key}");
        }
        let renames = json!({"version":1,"managementVlan":null,"uplink":null,
            "guestAssignments":[],"ssidRename":["wl0","wl0.1"]});
        assert!(validate_grants(&renames).is_ok());
        for list in [
            json!(["eth0"]),
            json!(["wl0", "wl0"]),
            json!("wl0"),
            json!([1]),
        ] {
            let mut bad = renames.clone();
            bad["ssidRename"] = list;
            assert!(validate_grants(&bad).is_err());
        }
        let mut half = renames.clone();
        half["uplink"] = json!("eth0");
        assert!(validate_grants(&half).is_err());
        for good in [
            "Ripps Café",
            "RippsJail",
            "📶 Home",
            "❤\u{FE0F} Wi-Fi",
            "Ψ-5G",
            "a b",
        ] {
            assert!(valid_ssid(good), "{good:?}");
        }
        for bad in [
            "",
            &"x".repeat(33),
            " Home",
            "Home ",
            "line\nbreak",
            "tab\there",
            "\u{7F}",
            "\u{85}",
            "Ripps\u{200B}Jail",
            "Ripps\u{200D}Jail",
            "liaJ\u{202E}sppiR",
            "Ripps\u{2066}Jail",
            "Ripps\u{00A0}Jail",
            "Ripps\u{3000}Jail",
            "soft\u{00AD}hyphen",
            "\u{FEFF}Home",
            "Home\u{E0041}\u{E0042}",
            "Home\u{E0100}",
            "Home\u{E000}",
            "\u{3164}",
            "a\u{2028}b",
        ] {
            assert!(!valid_ssid(bad), "{bad:?}");
        }
        assert!(granted(&good, "wl0.1", 40));
        assert!(!granted(&good, "wl0.1", 50));
        assert!(!granted(&good, "wl1.1", 40));
    }

    #[test]
    fn assignment_records_are_strict() {
        let good = assignment().json();
        assert_eq!(Assignment::from_json(&good).unwrap(), assignment());
        for (key, value) in [
            ("slot", json!("eth1")),
            ("vlan", json!(0)),
            ("uplink", json!("br0")),
            ("marker", json!("aethon-xyz")),
            ("extra", json!(1)),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(Assignment::from_json(&bad).is_err(), "{key}");
        }
        let plan = assignment().plan().unwrap();
        assert_eq!(
            (plan.bridge.as_str(), plan.tagged.as_str()),
            ("aeb0123456789ab", "aev0123456789ab")
        );
        // A joined record names the links it shares, never its own marker.
        let shared = joined().json();
        assert_eq!(shared["links"], MARKER);
        assert_eq!(Assignment::from_json(&shared).unwrap(), joined());
        let mut own = shared.clone();
        own["links"] = json!(JOINED);
        assert!(Assignment::from_json(&own).is_err());
        let plan = joined().plan().unwrap();
        assert_eq!(plan.bridge, "aeb0123456789ab");
    }

    #[test]
    fn guests_on_one_vlan_share_one_set_of_links() {
        let dir = std::env::temp_dir().join(format!("aethon-shared-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let other = "aethon-00000000000000000000000000000001";
        let cases = [
            (vec![assignment(), joined()], true),
            // Same VLAN, different links; different VLANs, same links.
            (
                vec![
                    assignment(),
                    Assignment {
                        links: other.into(),
                        ..joined()
                    },
                ],
                false,
            ),
            (
                vec![
                    assignment(),
                    Assignment {
                        vlan: 50,
                        ..joined()
                    },
                ],
                false,
            ),
            (
                vec![
                    assignment(),
                    Assignment {
                        uplink: "eth1".into(),
                        ..joined()
                    },
                ],
                false,
            ),
            (
                vec![
                    assignment(),
                    Assignment {
                        marker: MARKER.into(),
                        ..joined()
                    },
                ],
                false,
            ),
            // The guest that created the links left; the other keeps them.
            (vec![joined()], true),
        ];
        for (list, ok) in cases {
            save_assignments(&dir, &list).unwrap();
            assert_eq!(load_assignments(&dir).is_ok(), ok, "{list:?}");
        }
        save_assignments(&dir, &[joined()]).unwrap();
        assert_eq!(vlan_links(&dir, 40).unwrap().as_deref(), Some(MARKER));
        assert_eq!(vlan_links(&dir, 50).unwrap(), None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shared_bridges_carry_other_guests_only() {
        let mut topology = topology(Some("aeb0123456789ab"), true);
        topology["links"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"wl1.1","master":"br0","carrier":true}));
        let mut plan = joined().plan().unwrap();
        plan.peers = vec!["wl0.1".into()];
        // Without wl0.1 as a known peer, its presence would be foreign.
        let alone = joined().plan().unwrap();
        assert!(repair(&alone, MARKER, &topology, ours, up).is_err());
        // wl1.1 is back in br0 after a wireless restart; wl0.1 stays put.
        let steps = repair(&plan, MARKER, &topology, ours, up).unwrap();
        assert_eq!(
            steps.iter().map(Operation::json).collect::<Vec<_>>(),
            [
                json!({"kind":"detach","bridge":"br0","interface":"wl1.1"}),
                json!({"kind":"attach","bridge":"aeb0123456789ab","interface":"wl1.1"}),
            ]
        );
        topology["bridges"][1]["members"]
            .as_array_mut()
            .unwrap()
            .push(json!("wl1.1"));
        topology["links"][5]["master"] = json!("aeb0123456789ab");
        assert!(repair(&plan, MARKER, &topology, ours, up)
            .unwrap()
            .is_empty());
        let mut owner = assignment().plan().unwrap();
        owner.peers = vec!["wl1.1".into()];
        assert!(repair(&owner, MARKER, &topology, ours, up)
            .unwrap()
            .is_empty());
        // A guest not assigned to these links means someone else uses them.
        for stranger in ["wl1.2", "eth3"] {
            let mut foreign = topology.clone();
            foreign["bridges"][1]["members"]
                .as_array_mut()
                .unwrap()
                .push(json!(stranger));
            assert!(
                repair(&plan, MARKER, &foreign, ours, up).is_err(),
                "{stranger}"
            );
        }
    }
}
