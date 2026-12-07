//! Read-only Linux network topology observation.
use crate::Result;
use serde_json::{json, Value};
use std::{fs, path::Path};

pub fn survey(sysfs: &Path, vlan_config: &Path) -> Result<Value> {
    let mut links = Vec::new();
    let mut bridges = Vec::new();
    for entry in fs::read_dir(sysfs)? {
        let entry = entry?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "invalid interface name")?;
        let path = entry.path();
        let master = fs::read_link(path.join("master")).ok().and_then(|link| {
            link.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        });
        let carrier = match fs::read_to_string(path.join("carrier"))
            .ok()
            .as_deref()
            .map(str::trim)
        {
            Some("1") => Some(true),
            Some("0") => Some(false),
            _ => None,
        };
        links.push(json!({"name":name,"master":master,"carrier":carrier}));
        if path.join("bridge").is_dir() {
            let mut members = fs::read_dir(path.join("brif"))?
                .map(|member| member.map(|entry| entry.file_name().to_string_lossy().into_owned()))
                .collect::<std::io::Result<Vec<_>>>()?;
            members.sort();
            bridges.push(json!({"name":name,"members":members}));
        }
    }
    links.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    bridges.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let vlans = parse_vlans(&fs::read_to_string(vlan_config)?)?;
    Ok(json!({"complete":true,"links":links,"bridges":bridges,"vlans":vlans}))
}

pub(crate) fn parse_vlans(config: &str) -> Result<Vec<Value>> {
    let mut lines = config.lines();
    if !lines
        .next()
        .is_some_and(|line| line.contains("VLAN Dev name"))
        || !lines
            .next()
            .is_some_and(|line| line.starts_with("Name-Type:"))
    {
        return Err("unrecognized VLAN inventory".into());
    }
    let mut vlans = Vec::new();
    for line in lines.filter(|line| !line.trim().is_empty()) {
        let fields: Vec<_> = line.split('|').map(str::trim).collect();
        let [name, id, parent] = fields.as_slice() else {
            return Err("invalid VLAN record".into());
        };
        let vlan: u16 = id.parse()?;
        if name.is_empty() || parent.is_empty() || !(1..=4094).contains(&vlan) {
            return Err("invalid VLAN record".into());
        }
        vlans.push(json!({"name":name,"vlan":vlan,"parent":parent}));
    }
    Ok(vlans)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlan_config_formats() {
        let header = "VLAN Dev name | VLAN ID\nName-Type: VLAN_NAME_TYPE_PLUS_VID_NO_PAD\n";
        assert!(parse_vlans(header).unwrap().is_empty());
        assert_eq!(
            parse_vlans(&format!("{header}vlan50 | 50 | eth0\n")).unwrap(),
            vec![json!({"name":"vlan50","vlan":50,"parent":"eth0"})]
        );
        assert!(parse_vlans(&format!("{header}garbled\n")).is_err());
    }
}
