//! Journaled, time-limited guest VLAN staging with an independent rollback
//! watchdog. Used by local hardware qualification trials and, through
//! `assign`, by owner-granted assignments a controller confirms.
use crate::{
    kernel,
    planner::{self, GuestPlan},
    transaction::Operation,
    Result,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    thread,
    time::Duration,
};

pub(crate) fn private(path: &Path, directory: bool) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    // SAFETY: geteuid has no arguments or memory side effects.
    if meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file()
        }
    {
        return Err(
            "state and policy must be private, owner-owned regular files/directories".into(),
        );
    }
    Ok(())
}

pub(crate) fn lock(directory: &Path) -> Result<File> {
    private(directory, true)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(directory.join("lock"))?;
    // SAFETY: flock operates on the live file descriptor; the File owns the lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(file)
}

fn token() -> Result<String> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "secure random unavailable")?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

pub(crate) fn boot_id() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}

pub(crate) fn uptime() -> Result<u64> {
    let raw = fs::read_to_string("/proc/uptime")?;
    Ok(raw
        .split_whitespace()
        .next()
        .ok_or("missing uptime")?
        .split('.')
        .next()
        .ok_or("missing uptime")?
        .parse()?)
}

fn save(directory: &Path, journal: &Value) -> Result<()> {
    save_named(directory, "journal.json", journal)
}

pub(crate) fn save_named(directory: &Path, name: &str, journal: &Value) -> Result<()> {
    let temp = directory.join(format!(".journal-{}", token()?));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(serde_json::to_string(journal)?.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, directory.join(name))?;
        File::open(directory)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

pub(crate) fn load(directory: &Path) -> Result<Option<Value>> {
    let path = directory.join("journal.json");
    if !path.exists() {
        return Ok(None);
    }
    private(&path, false)?;
    let journal: Value = serde_json::from_str(&fs::read_to_string(path)?)?;
    validate_journal(&journal)?;
    Ok(Some(journal))
}

fn validate_journal(journal: &Value) -> Result<()> {
    if journal["version"] != 1
        || !journal["marker"].as_str().is_some_and(|marker| {
            marker
                .strip_prefix("aethon-")
                .is_some_and(|id| id.len() == 32 && id.bytes().all(|c| c.is_ascii_hexdigit()))
        })
    {
        return Err("invalid transaction journal".into());
    }
    Ok(())
}

pub(crate) fn plan_from(journal: &Value) -> Result<GuestPlan> {
    let slot = journal["slot"].as_str().ok_or("missing journal slot")?;
    let vlan = journal["vlan"]
        .as_u64()
        .ok_or("missing journal VLAN")?
        .try_into()?;
    let (observed, policy) = (&journal["observed"], &journal["policy"]);
    match journal.get("join") {
        Some(owner) => {
            let owner = owner.as_str().ok_or("invalid journal join")?;
            planner::prepare_join(observed, policy, slot, vlan, owner)
        }
        None => planner::prepare(observed, policy, slot, vlan)?
            .runtime_names(journal["marker"].as_str().ok_or("missing marker")?),
    }
}

/// The alias of the links a plan uses: its own marker, or the marker of the
/// assignment whose links it joins.
fn owner<'a>(plan: &'a GuestPlan, marker: &'a str) -> &'a str {
    plan.links.as_deref().unwrap_or(marker)
}

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn fuzz_journal(journal: &Value) -> Result<GuestPlan> {
    validate_journal(journal)?;
    plan_from(journal)
}

pub(crate) fn link<'a>(topology: &'a Value, name: &str) -> Option<&'a Value> {
    topology["links"]
        .as_array()?
        .iter()
        .find(|link| link["name"] == name)
}

pub(crate) fn master<'a>(topology: &'a Value, name: &str) -> Option<&'a str> {
    link(topology, name)?.get("master")?.as_str()
}

fn protected(plan: &GuestPlan, journal: &Value, topology: &Value) -> Result<()> {
    for name in ["br0", plan.uplink.as_str(), plan.slot.as_str()] {
        if kernel::interface_index(name)?
            != journal["ifindices"][name]
                .as_u64()
                .ok_or("missing interface identity")? as u32
        {
            return Err("existing interface identity changed".into());
        }
    }
    if master(topology, &plan.uplink) != Some("br0")
        || link(topology, &plan.uplink).is_none_or(|v| v["carrier"] != true)
    {
        return Err("management uplink changed".into());
    }
    Ok(())
}

fn owned(plan: &GuestPlan, marker: &str, topology: &Value, name: &str) -> Result<()> {
    identity(plan, owner(plan, marker), topology, name, false)
}

fn identity(
    plan: &GuestPlan,
    marker: &str,
    topology: &Value,
    name: &str,
    recovery: bool,
) -> Result<()> {
    let alias = kernel::alias(name)?;
    let unmarked = recovery && alias.is_empty();
    if alias != marker && !unmarked {
        return Err("interface ownership mismatch".into());
    }
    if unmarked && (kernel::admin_up(name)? || master(topology, name).is_some()) {
        return Err("unmarked transaction link is active or attached".into());
    }
    if name == plan.bridge {
        let bridge = topology["bridges"]
            .as_array()
            .and_then(|bridges| bridges.iter().find(|b| b["name"] == name))
            .ok_or("owned bridge type mismatch")?;
        if !bridge["members"].as_array().is_some_and(|members| {
            if unmarked {
                members.is_empty()
            } else {
                // A shared bridge also carries the other guests assigned to it.
                members.iter().all(|m| {
                    m == &plan.slot || m == &plan.tagged || plan.peers.iter().any(|p| m == p)
                })
            }
        }) {
            return Err("unexpected owned bridge members".into());
        }
    } else if name == plan.tagged {
        if !topology["vlans"].as_array().is_some_and(|vlans| {
            vlans
                .iter()
                .any(|v| v["name"] == name && v["parent"] == plan.uplink && v["vlan"] == plan.vlan)
        }) {
            return Err("owned VLAN identity mismatch".into());
        }
    } else {
        return Err("unexpected owned interface".into());
    }
    if unmarked {
        let addresses = kernel::command(&kernel::tool("ip")?, &["addr", "show", "dev", name])?;
        if addresses.lines().any(|line| {
            line.trim_start().starts_with("inet ") || line.trim_start().starts_with("inet6 ")
        }) {
            return Err("unmarked transaction link has addresses".into());
        }
    }
    Ok(())
}

pub(crate) fn readback(
    plan: &GuestPlan,
    marker: &str,
    operation: &Operation,
    topology: &Value,
) -> Result<()> {
    match operation {
        Operation::CreateBridge(name)
        | Operation::CreateTagged {
            interface: name, ..
        } => owned(plan, marker, topology, name)?,
        Operation::Attach { bridge, interface } if master(topology, interface) == Some(bridge) => {}
        Operation::Detach { interface, .. }
            if link(topology, interface).is_some() && master(topology, interface).is_none() => {}
        Operation::Activate(name) if kernel::admin_up(name)? => {}
        Operation::Deactivate(name) if !kernel::admin_up(name)? => {}
        Operation::DeleteBridge(name)
        | Operation::DeleteTagged {
            interface: name, ..
        } if link(topology, name).is_none() => {}
        _ => return Err("kernel readback did not match operation".into()),
    }
    Ok(())
}

pub(crate) fn final_readback(plan: &GuestPlan, journal: &Value) -> Result<()> {
    let topology = kernel::topology()?;
    let marker = journal["marker"].as_str().ok_or("missing marker")?;
    protected(plan, journal, &topology)?;
    owned(plan, marker, &topology, &plan.bridge)?;
    owned(plan, marker, &topology, &plan.tagged)?;
    for name in [&plan.bridge, &plan.tagged] {
        let addresses = kernel::command(&kernel::tool("ip")?, &["addr", "show", "dev", name])?;
        if addresses.lines().any(|line| {
            line.trim_start().starts_with("inet ") || line.trim_start().starts_with("inet6 ")
        }) {
            return Err("owned forwarding interface unexpectedly has a local address".into());
        }
    }
    if master(&topology, &plan.slot) != Some(&plan.bridge)
        || master(&topology, &plan.tagged) != Some(&plan.bridge)
        || !kernel::admin_up(&plan.bridge)?
        || !kernel::admin_up(&plan.tagged)?
    {
        return Err("staged topology incomplete".into());
    }
    Ok(())
}

// Recovery derives inverse actions from the original approved plan plus actual
// kernel state, so a crash between a command and journal update is recoverable.
// Unmarked links are recoverable only at their journaled random name,
// with the expected kind and no activation, addresses or attachments.
fn recover_locked(directory: &Path, journal: &Value) -> Result<()> {
    let plan = plan_from(journal)?;
    let marker = journal["marker"].as_str().ok_or("missing marker")?;
    let topology = kernel::topology()?;
    if plan.links.is_some() {
        leave_shared(&plan, journal, &topology)?;
    } else if journal["bootId"] != boot_id()? {
        if link(&topology, &plan.bridge).is_some()
            || link(&topology, &plan.tagged).is_some()
            || master(&topology, &plan.slot) != Some("br0")
            || master(&topology, &plan.uplink) != Some("br0")
        {
            return Err("topology not restored after reboot; manual review required".into());
        }
    } else {
        // Recovery does not rely on carrier: losing the uplink can trigger it.
        for name in ["br0", plan.uplink.as_str(), plan.slot.as_str()] {
            if kernel::interface_index(name)?
                != journal["ifindices"][name]
                    .as_u64()
                    .ok_or("missing interface identity")? as u32
            {
                return Err("existing interface identity changed; manual review required".into());
            }
        }
        for name in [&plan.bridge, &plan.tagged] {
            if link(&topology, name).is_some() {
                identity(&plan, marker, &topology, name, true)?;
            }
        }
        let run = |op: Operation| -> Result<()> {
            kernel::execute(&op, marker)?;
            readback(&plan, marker, &op, &kernel::topology()?)
        };
        // Stop forwarding on owned links before restoring the guest to br0.
        for name in [&plan.bridge, &plan.tagged] {
            if link(&kernel::topology()?, name).is_some() && kernel::admin_up(name)? {
                run(Operation::Deactivate(name.clone()))?;
            }
        }
        let current = kernel::topology()?;
        match master(&current, &plan.slot) {
            Some("br0") => {}
            Some(name) if name == plan.bridge => {
                run(Operation::Detach {
                    bridge: plan.bridge.clone(),
                    interface: plan.slot.clone(),
                })?;
                run(Operation::Attach {
                    bridge: "br0".into(),
                    interface: plan.slot.clone(),
                })?;
            }
            None => run(Operation::Attach {
                bridge: "br0".into(),
                interface: plan.slot.clone(),
            })?,
            _ => return Err("guest moved by another owner; manual review required".into()),
        }
        let current = kernel::topology()?;
        if link(&current, &plan.tagged).is_some() {
            if let Some(bridge) = master(&current, &plan.tagged) {
                if bridge != plan.bridge {
                    return Err("tagged link has unexpected owner".into());
                }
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
        if link(&kernel::topology()?, &plan.bridge).is_some() {
            run(Operation::DeleteBridge(plan.bridge.clone()))?;
        }
        let current = kernel::topology()?;
        if master(&current, &plan.slot) != Some("br0")
            || master(&current, &plan.uplink) != Some("br0")
            || link(&current, &plan.bridge).is_some()
            || link(&current, &plan.tagged).is_some()
        {
            return Err("rollback readback failed".into());
        }
    }
    fs::remove_file(directory.join("journal.json"))?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

/// Undoes a join: only the guest moves back to br0. The shared links belong to
/// the assignments that remain and are never changed here.
fn leave_shared(plan: &GuestPlan, journal: &Value, topology: &Value) -> Result<()> {
    if journal["bootId"] != boot_id()? {
        // After a reboot the firmware put the guest back in br0.
        if master(topology, &plan.slot) != Some("br0")
            || master(topology, &plan.uplink) != Some("br0")
        {
            return Err("topology not restored after reboot; manual review required".into());
        }
        return Ok(());
    }
    for name in ["br0", plan.uplink.as_str(), plan.slot.as_str()] {
        if kernel::interface_index(name)?
            != journal["ifindices"][name]
                .as_u64()
                .ok_or("missing interface identity")? as u32
        {
            return Err("existing interface identity changed; manual review required".into());
        }
    }
    let marker = journal["marker"].as_str().ok_or("missing marker")?;
    let run = |op: Operation| -> Result<()> {
        kernel::execute(&op, marker)?;
        readback(plan, marker, &op, &kernel::topology()?)
    };
    match master(topology, &plan.slot) {
        Some("br0") => {}
        Some(name) if name == plan.bridge => {
            run(Operation::Detach {
                bridge: plan.bridge.clone(),
                interface: plan.slot.clone(),
            })?;
            run(Operation::Attach {
                bridge: "br0".into(),
                interface: plan.slot.clone(),
            })?;
        }
        None => run(Operation::Attach {
            bridge: "br0".into(),
            interface: plan.slot.clone(),
        })?,
        _ => return Err("guest moved by another owner; manual review required".into()),
    }
    let current = kernel::topology()?;
    if master(&current, &plan.slot) != Some("br0") || master(&current, &plan.uplink) != Some("br0")
    {
        return Err("rollback readback failed".into());
    }
    Ok(())
}

pub fn recover(directory: &Path) -> Result<()> {
    let _lock = lock(directory)?;
    if let Some(journal) = load(directory)? {
        rollback_locked(directory, &journal)?;
    }
    Ok(())
}

/// Undoes a staged transaction. An assignment's guest stays off the air while
/// it moves back, so its stations renew on the original network. A journal
/// left behind by a confirm that crashed before removing it is just cleared.
pub(crate) fn rollback_locked(directory: &Path, journal: &Value) -> Result<()> {
    let assignment = journal["kind"] == "assignment";
    if assignment && crate::assign::confirmed(directory, journal)? {
        fs::remove_file(directory.join("journal.json"))?;
        File::open(directory)?.sync_all()?;
        return Ok(());
    }
    let slot = journal["slot"].as_str().ok_or("missing journal slot")?;
    if assignment {
        let _ = kernel::bss(slot, false);
    }
    recover_locked(directory, journal)?;
    if assignment && kernel::bss_enabled(slot) {
        kernel::bss(slot, true)?;
    }
    Ok(())
}

fn worker_state(directory: &Path, marker: &str, phase: &str, error: Option<&str>) -> Result<()> {
    save_named(
        directory,
        "watchdog.json",
        &json!({
            "marker":marker,"pid":std::process::id(),"phase":phase,
            "uptime":uptime()?,"error":error
        }),
    )
}

pub fn status(directory: &Path) -> Result<Value> {
    if !directory.exists() {
        return Ok(json!({"pending":false}));
    }
    let _lock = lock(directory)?;
    let journal = load(directory)?;
    let state_path = directory.join("watchdog.json");
    let worker = if state_path.exists() {
        private(&state_path, false)?;
        serde_json::from_str::<Value>(&fs::read_to_string(state_path)?)?
    } else {
        Value::Null
    };
    let Some(journal) = journal else {
        return Ok(json!({"pending":false,"watchdog":worker}));
    };
    let marker = journal["marker"].as_str().ok_or("missing marker")?;
    let deadline = journal["deadline"].as_u64().ok_or("missing deadline")?;
    let active = worker["marker"] == marker
        && worker["pid"].as_u64().is_some_and(|pid| {
            fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|raw| {
                let args: Vec<_> = raw.split(|b| *b == 0).collect();
                args.contains(&b"trial-watchdog".as_slice()) && args.contains(&marker.as_bytes())
            })
        });
    let remaining = if journal["bootId"] == boot_id()? {
        deadline.saturating_sub(uptime()?)
    } else {
        0
    };
    Ok(
        json!({"pending":true,"marker":marker,"phase":journal["phase"],
        "remainingSeconds":remaining,"watchdogRunning":active,"watchdog":worker}),
    )
}

pub fn watchdog(directory: &Path, marker: &str) -> Result<()> {
    private(directory, true)?;
    let journal = load(directory)?.ok_or("watchdog journal missing")?;
    if journal["marker"] != marker {
        return Err("watchdog transaction mismatch".into());
    }
    let deadline = journal["deadline"].as_u64().ok_or("invalid deadline")?;
    // Acknowledge the journal before stage can write. The child is detached
    // from the SSH session and has no inherited terminal descriptors.
    worker_state(directory, marker, "armed", None)?;
    let ready = directory.join(format!("{marker}.ready"));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&ready)?
        .sync_all()?;
    let mut last_error: Option<String> = None;
    loop {
        let result = (|| -> Result<bool> {
            let _lock = lock(directory)?;
            let Some(current) = load(directory)? else {
                // Do not overwrite another transaction's diagnostic record.
                if directory.join("watchdog.json").exists()
                    && serde_json::from_str::<Value>(&fs::read_to_string(
                        directory.join("watchdog.json"),
                    )?)?["marker"]
                        == marker
                {
                    let _ = worker_state(directory, marker, "journal-cleared", None);
                }
                return Ok(true);
            };
            if current["marker"] != marker {
                return Ok(true);
            }
            if uptime()? >= deadline
                || current["bootId"] != boot_id()?
                || current["phase"] == "rollback"
            {
                if last_error.is_none() {
                    let _ = worker_state(directory, marker, "recovering", None);
                }
                rollback_locked(directory, &current)?;
                let _ = worker_state(directory, marker, "recovered", None);
                return Ok(true);
            }
            Ok(false)
        })();
        match result {
            Ok(true) => break,
            Ok(false) => {}
            Err(error) => {
                let message = error.to_string();
                if last_error.as_deref() != Some(&message) {
                    if let Ok(_lock) = lock(directory) {
                        if load(directory)
                            .ok()
                            .flatten()
                            .is_some_and(|j| j["marker"] == marker)
                        {
                            let _ = worker_state(directory, marker, "retrying", Some(&message));
                        }
                    }
                    last_error = Some(message);
                }
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    let _ = fs::remove_file(ready);
    Ok(())
}

fn qualification_vlan(policy: &Value, vlan: u16) -> Result<()> {
    if policy["qualificationApproved"] != true
        || policy["managementVlan"] != 30
        || !matches!(vlan, 40 | 50)
    {
        return Err(
            "local qualification approval, Family VLAN 30 and IoT 40 or Strict 50 required".into(),
        );
    }
    Ok(())
}

pub fn stage(
    directory: &Path,
    policy_path: &Path,
    slot: &str,
    vlan: u16,
    seconds: u64,
) -> Result<Value> {
    if !(30..=300).contains(&seconds) {
        return Err("trial must last 30–300 seconds".into());
    }
    if directory != Path::new("/jffs/addons/aethon/trial") {
        return Err("hardware trials require the single durable JFFS state directory".into());
    }
    private(policy_path, false)?;
    let policy: Value = serde_json::from_str(&fs::read_to_string(policy_path)?)?;
    qualification_vlan(&policy, vlan)?;
    let observed = crate::survey()?;
    // Live trials change bridges and VLANs: only on qualified hardware.
    if observed["qualified"] != true {
        return Err(
            "hardware trials need a qualified device (Asuswrt-Merlin 388 in AP mode)".into(),
        );
    }
    let plan = planner::prepare(&observed, &policy, slot, vlan)?;
    let controller = policy["controllerIp"]
        .as_str()
        .ok_or("controllerIp required")?
        .parse()?;
    if kernel::uplink_proof(controller)?["uplink"] != plan.uplink {
        return Err("uplink proof does not match policy".into());
    }
    let clients = &observed["wirelessClients"];
    if !clients["interfaces"].as_array().is_some_and(|interfaces| {
        interfaces.iter().any(|i| {
            i["interface"] == slot && i["associationAvailable"] == true && i["apIsolate"] == true
        })
    }) || clients["clients"]
        .as_array()
        .is_none_or(|clients| clients.iter().any(|c| c["interface"] == slot))
    {
        return Err(
            "spare guest must be isolated and have no associated clients before stage".into(),
        );
    }
    kernel::guest_conflicts(slot)?;
    stage_prepared(
        directory,
        policy,
        observed,
        slot,
        vlan,
        seconds,
        Kind::Trial,
        None,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Local qualification: always rolled back.
    Trial,
    /// Owner-granted and controller-confirmed. Checks for conflicting add-ons
    /// under the lock and keeps the guest BSS down while it moves.
    Assignment,
    /// An assignment in the namespace lab, which has no firmware add-ons.
    #[cfg(feature = "lab")]
    LabAssignment,
}

/// Stages `slot` onto `vlan` until confirmed or rolled back by the watchdog.
/// `join` names the assignment whose links already carry `vlan`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_prepared(
    directory: &Path,
    policy: Value,
    observed: Value,
    slot: &str,
    vlan: u16,
    seconds: u64,
    kind: Kind,
    join: Option<&str>,
) -> Result<Value> {
    if join.is_some() && kind == Kind::Trial {
        return Err("hardware trials never join existing links".into());
    }
    let assignment = kind != Kind::Trial;
    if !(30..=300).contains(&seconds) {
        return Err("trial must last 30–300 seconds".into());
    }
    if !directory.exists() {
        fs::DirBuilder::new().mode(0o700).create(directory)?;
    }
    private(directory, true)?;
    let directory = directory.canonicalize()?;
    let _lock = lock(&directory)?;
    if load(&directory)?.is_some() {
        return Err("pending transaction; recover first".into());
    }
    // Grants may have been revoked since the caller checked them.
    if assignment {
        crate::assign::still_granted(&directory, &policy, slot, vlan, join)?;
    }
    if kind == Kind::Assignment || policy["qualificationApproved"] == true {
        kernel::guest_conflicts(slot)?;
    }
    // Revalidate topology after taking the lock.
    // Persist only fields needed to rebuild the plan; exclude station
    // addresses and SSID text from the durable transaction journal.
    let slots: Vec<_> = observed["ssidSlots"].as_array().ok_or("missing SSID slots")?
        .iter().map(|slot| json!({"slot":slot["slot"],"interface":slot["interface"],"enabled":slot["enabled"]})).collect();
    let fresh = json!({
        "api":observed["api"],"model":observed["model"],"firmwareBuild":observed["firmwareBuild"],
        "radios":observed["radios"],"ssidSlots":slots,"topology":kernel::topology()?
    });
    let marker = format!("aethon-{}", token()?);
    let plan = match join {
        Some(owner) => {
            let mut plan = planner::prepare_join(&fresh, &policy, slot, vlan, owner)?;
            let dir = directory.parent().ok_or("invalid state directory")?;
            plan.peers = crate::assign::link_peers(dir, owner, slot)?;
            plan
        }
        None => {
            let plan = planner::prepare(&fresh, &policy, slot, vlan)?.runtime_names(&marker)?;
            if [&plan.bridge, &plan.tagged]
                .iter()
                .any(|name| link(&fresh["topology"], name).is_some())
            {
                return Err("random transaction name already exists".into());
            }
            plan
        }
    };
    let deadline = uptime()?.checked_add(seconds).ok_or("invalid deadline")?;
    let mut indices = serde_json::Map::new();
    for name in ["br0", plan.uplink.as_str(), plan.slot.as_str()] {
        indices.insert(name.into(), json!(kernel::interface_index(name)?));
    }
    let mut journal = json!({"version":1,"kind":if assignment { "assignment" } else { "trial" },"marker":marker,"bootId":boot_id()?,"deadline":deadline,
        "phase":"staging","observed":fresh,"policy":policy,"slot":slot,"vlan":vlan,"ifindices":indices});
    if let Some(owner) = join {
        journal["join"] = json!(owner);
    }
    save(&directory, &journal)?;
    let ready = directory.join(format!("{marker}.ready"));
    let mut command = Command::new(std::env::current_exe()?);
    command
        .arg("trial-watchdog")
        .arg(&directory)
        .arg(&marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe and creates an independent session.
    unsafe {
        command.pre_exec(|| {
            if libc::signal(libc::SIGHUP, libc::SIG_IGN) == libc::SIG_ERR || libc::setsid() < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = command.spawn();
    let result = (|| -> Result<()> {
        let child = match &mut child {
            Ok(child) => child,
            Err(e) => return Err(format!("watchdog could not start: {e}").into()),
        };
        for _ in 0..50 {
            if ready.is_file() {
                break;
            }
            if child.try_wait()?.is_some() {
                return Err("watchdog exited before arming".into());
            }
            thread::sleep(Duration::from_millis(100));
        }
        if !ready.is_file() {
            return Err("watchdog did not arm".into());
        }
        if assignment {
            kernel::bss(slot, false)?;
        }
        for operation in &plan.operations {
            if uptime()? >= deadline || child.try_wait()?.is_some() {
                return Err("trial deadline or watchdog failure".into());
            }
            let before = kernel::topology()?;
            protected(&plan, &journal, &before)?;
            for name in [&plan.bridge, &plan.tagged] {
                if link(&before, name).is_some() {
                    owned(&plan, &marker, &before, name)?;
                }
            }
            match operation {
                Operation::Detach { bridge, interface }
                    if master(&before, interface) != Some(bridge) =>
                {
                    return Err("detach precondition changed".into())
                }
                Operation::Attach { interface, .. }
                    if link(&before, interface).is_none()
                        || master(&before, interface).is_some() =>
                {
                    return Err("attach precondition changed".into())
                }
                Operation::CreateBridge(name)
                | Operation::CreateTagged {
                    interface: name, ..
                } if link(&before, name).is_some() => {
                    return Err("destination appeared before create".into())
                }
                _ => {}
            }
            kernel::execute(operation, &marker)?;
            let after = kernel::topology()?;
            readback(&plan, &marker, operation, &after)?;
            protected(&plan, &journal, &after)?;
        }
        final_readback(&plan, &journal)?;
        if child.try_wait()?.is_some() {
            return Err("watchdog exited during stage".into());
        }
        if assignment && kernel::bss_enabled(slot) {
            kernel::bss(slot, true)?;
        }
        journal["phase"] = json!("pending");
        save(&directory, &journal)?;
        Ok(())
    })();
    // A long-lived caller (`serve`) reaps the watchdog when it exits.
    if let Ok(mut child) = child {
        thread::spawn(move || {
            let _ = child.wait();
        });
    }
    if let Err(error) = result {
        journal["phase"] = json!("rollback");
        save(&directory, &journal)?;
        rollback_locked(&directory, &journal)?;
        return Err(error);
    }
    Ok(
        json!({"trial":true,"marker":marker,"slot":slot,"vlan":vlan,"uplink":plan.uplink,
        "rollbackAfterSeconds":deadline.saturating_sub(uptime()?),"deadlineUptime":deadline,"writeSupported":false}),
    )
}

// A lab build has a separate CLI entry point, constrained to the exact
// disposable veth layout. Never included in normal release builds.
#[cfg(feature = "lab")]
pub fn lab_stage(directory: &Path, seconds: u64, vlan: u16) -> Result<Value> {
    lab_prepared(directory, seconds, vlan, Kind::Trial, "wl0.1", None)
}

/// A granted assignment of `slot` staged on the lab topology, into
/// `<directory>/state`; it joins the VLAN's links if an assignment owns them.
#[cfg(feature = "lab")]
pub fn lab_assign(directory: &Path, seconds: u64, vlan: u16, slot: &str) -> Result<Value> {
    let state = directory.join("state");
    if !state.exists() {
        fs::DirBuilder::new().mode(0o700).create(&state)?;
    }
    let join = crate::assign::vlan_links(directory, vlan)?;
    lab_prepared(
        &state,
        seconds,
        vlan,
        Kind::LabAssignment,
        slot,
        join.as_deref(),
    )
}

#[cfg(feature = "lab")]
fn lab_prepared(
    directory: &Path,
    seconds: u64,
    vlan: u16,
    kind: Kind,
    slot: &str,
    join: Option<&str>,
) -> Result<Value> {
    if !matches!(vlan, 40 | 50) {
        return Err("unsupported lab VLAN".into());
    }
    if !matches!(slot, "wl0.1" | "wl1.1") || (kind == Kind::Trial && slot != "wl0.1") {
        return Err("unsupported lab slot".into());
    }
    let switch_vlan = format!("switch0.{vlan}");
    let topology = kernel::topology()?;
    let mut names: Vec<_> = topology["links"]
        .as_array()
        .ok_or("missing lab links")?
        .iter()
        .filter_map(|v| v["name"].as_str())
        .collect();
    // Assignments may add a second guest pair and their own owned links.
    let added = |name: &str| {
        kind != Kind::Trial
            && (matches!(name, "wl1.1" | "client1")
                || (name.starts_with("aeb") || name.starts_with("aev"))
                    && name.len() == 15
                    && name[3..].bytes().all(|c| c.is_ascii_hexdigit()))
    };
    if !names.contains(&slot) {
        return Err("lab slot is missing".into());
    }
    names.retain(|name| !added(name));
    names.sort_unstable();
    if names
        != [
            "br0",
            "client0",
            "eth0",
            "lo",
            "native0",
            "nativepeer",
            "switch0",
            switch_vlan.as_str(),
            "wl0.1",
        ]
    {
        return Err("lab requires exact isolated veth topology".into());
    }
    // Require the veth driver's sysfs layout and never accept actual hardware.
    for name in ["eth0", slot, "native0"] {
        let base = Path::new("/sys/class/net").join(name);
        if base.join("device").exists()
            || fs::read_to_string(base.join("iflink"))?.trim()
                == fs::read_to_string(base.join("ifindex"))?.trim()
        {
            return Err("lab requires virtual paired interfaces".into());
        }
    }
    let observed: Value =
        serde_json::from_str(include_str!("../tests/fixtures/ax88u-inventory.json"))?;
    let mut policy: Value =
        serde_json::from_str(include_str!("../tests/fixtures/ax88u-policy.json"))?;
    let mut observed = observed;
    if slot != "wl0.1" {
        observed["ssidSlots"]
            .as_array_mut()
            .ok_or("missing lab SSID slots")?
            .push(json!({"slot":slot,"interface":slot,"enabled":true}));
    }
    policy["guestAssignments"] = json!([{"slot":slot,"vlan":vlan}]);
    stage_prepared(directory, policy, observed, slot, vlan, seconds, kind, join)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qualification_only_allows_iot_and_strict() {
        let policy = json!({"qualificationApproved":true,"managementVlan":30});
        for vlan in [40, 50] {
            assert!(qualification_vlan(&policy, vlan).is_ok());
        }
        for vlan in [0, 10, 20, 30, 99, 4095] {
            assert!(qualification_vlan(&policy, vlan).is_err());
        }
        assert!(qualification_vlan(&json!({"managementVlan":30}), 40).is_err());
    }
    #[test]
    fn durable_journal_roundtrip_and_validation() {
        let path = std::env::temp_dir().join(format!("aethon-journal-{}", token().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let _lock = lock(&path).unwrap();
        assert!(load(&path).unwrap().is_none());
        let marker = format!("aethon-{}", token().unwrap());
        let mut journal = json!({"version":1,"marker":marker,"phase":"staging"});
        save(&path, &journal).unwrap();
        assert_eq!(load(&path).unwrap().unwrap(), journal);
        journal["phase"] = json!("pending");
        save(&path, &journal).unwrap();
        assert_eq!(load(&path).unwrap().unwrap(), journal);
        journal["marker"] = json!("invalid");
        save(&path, &journal).unwrap();
        assert!(load(&path).is_err());
        fs::remove_dir_all(path).unwrap();
    }
}
