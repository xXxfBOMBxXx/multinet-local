//! Turns the raw interface inventory into internet paths.
//!
//! A *path* is an interface that can reach the internet on its own: it is up, has a
//! globally scoped address and a default route. Everything else is reported with the reason
//! it was excluded so the UI can explain itself instead of silently hiding interfaces.

use std::collections::HashMap;

use crate::{
    config::{Config, PathRule},
    model::{ExclusionReason, Independence, Interface, LinkKind, Path},
};

/// Stable identity for an interface: hardware is identified by its MAC address, everything
/// else (tunnels, bridges, VLANs) by name. Interface *names* may change across reboots on
/// some systems; MAC addresses of physical cards do not.
pub fn stable_id(itf: &Interface) -> String {
    let virtualish = itf.kind.is_tunnel() || itf.kind == LinkKind::Virtual || itf.kind == LinkKind::Loopback;
    match (&itf.mac, virtualish) {
        (Some(mac), false) => format!("mac-{}", mac.replace(':', "")),
        _ => format!("name-{}", itf.name),
    }
}

/// Follow `parent` links down to the device that physically carries the traffic.
fn root_device<'a>(itf: &'a Interface, by_name: &HashMap<&str, &'a Interface>) -> &'a Interface {
    let mut cur = itf;
    let mut hops = 0;
    while let Some(parent) = cur.parent.as_deref().and_then(|n| by_name.get(n)).copied() {
        if !std::ptr::eq(parent, cur) && hops < 8 {
            cur = parent;
            hops += 1;
        } else {
            break;
        }
    }
    cur
}

fn rule_for<'a>(rules: &'a [PathRule], id: &str, itf: &Interface) -> Option<&'a PathRule> {
    rules.iter().find(|r| r.id.as_deref() == Some(id) || r.name.as_deref() == Some(itf.name.as_str()))
}

/// Build the path list from an inventory snapshot.
pub fn build_paths(inventory: &[Interface], config: &Config) -> Vec<Path> {
    let by_name: HashMap<&str, &Interface> = inventory.iter().map(|i| (i.name.as_str(), i)).collect();

    // "Ethernet 2" only when there is more than one interface of that kind.
    let mut count_by_kind: HashMap<LinkKind, usize> = HashMap::new();
    for itf in inventory {
        if itf.kind != LinkKind::Loopback {
            *count_by_kind.entry(itf.kind).or_default() += 1;
        }
    }
    let mut ordinal_by_kind: HashMap<LinkKind, usize> = HashMap::new();

    let mut paths: Vec<Path> = Vec::new();
    for itf in inventory {
        if itf.kind == LinkKind::Loopback || itf.name == "lo" {
            continue;
        }
        let id = stable_id(itf);
        let rule = rule_for(&config.paths.overrides, &id, itf);
        let ordinal = { let n = ordinal_by_kind.entry(itf.kind).or_default(); *n += 1; *n };

        let exclusion = if !itf.oper_up() {
            Some(ExclusionReason::LinkDown)
        } else if itf.addrs.is_empty() {
            Some(ExclusionReason::NoAddress)
        } else if !itf.has_default_route {
            Some(ExclusionReason::NoDefaultRoute)
        } else {
            None
        };

        let excluded_by_user = config.is_excluded(&id, &itf.name);
        let default_enabled = !itf.kind.is_tunnel() || config.paths.enable_tunnels;
        let enabled = !excluded_by_user && rule.and_then(|r| r.enabled).unwrap_or(default_enabled);

        let base_label = itf
            .alias
            .clone()
            .or_else(|| rule.and_then(|r| r.alias.clone()))
            .unwrap_or_else(|| match count_by_kind.get(&itf.kind).copied().unwrap_or(0) {
                0 | 1 => itf.kind.label().to_string(),
                _ => format!("{} {ordinal}", itf.kind.label()),
            });

        let root = root_device(itf, &by_name);
        let uplink_group = if itf.kind.is_tunnel() {
            format!("tunnel:{}", itf.name)
        } else if root.mac.as_deref().is_some_and(|m| !m.is_empty()) && !matches!(root.kind, LinkKind::Tunnel | LinkKind::Virtual) {
            format!("mac:{}", root.mac.clone().unwrap_or_default())
        } else {
            format!("dev:{}", root.name)
        };

        paths.push(Path {
            id,
            label: base_label,
            interface: itf.clone(),
            enabled,
            exclusion,
            independence: if itf.kind.is_tunnel() {
                Independence::TunnelOverUnknownLink
            } else {
                Independence::Independent
            },
            uplink_group,
        });
    }

    // Paths whose gateway is the same piece of hardware share whatever uplink that router has.
    let mut by_gw: HashMap<(String, String), usize> = HashMap::new(); // (gateway mac, gateway ip)
    for p in &paths {
        if let (Some(mac), Some(ip)) = (&p.interface.gateway_mac, p.interface.gateways.first()) {
            *by_gw.entry((mac.clone(), ip.to_string())).or_default() += 1;
        }
    }
    for p in &mut paths {
        if p.independence == Independence::Independent {
            if let (Some(mac), Some(ip)) = (&p.interface.gateway_mac, p.interface.gateways.first()) {
                if by_gw.get(&(mac.clone(), ip.to_string())).copied().unwrap_or(0) > 1 {
                    p.independence = Independence::SharedGateway;
                }
            }
        }
    }

    // Usable and enabled first, then usable but disabled, then excluded.
    paths.sort_by_key(|p| {
        let rank = match (p.exclusion.is_none(), p.enabled) {
            (true, true) => 0,
            (true, false) => 1,
            _ => 2,
        };
        (rank, p.interface.index)
    });
    paths
}

/// Paths that may carry traffic right now: usable, enabled, not excluded.
pub fn active_paths(paths: &[Path]) -> Vec<&Path> {
    paths.iter().filter(|p| p.exclusion.is_none() && p.enabled).collect()
}

/// Summarise which interface names ended up where; used by the CLI `paths` command.
pub fn excluded_summary(paths: &[Path]) -> Vec<(String, ExclusionReason)> {
    paths
        .iter()
        .filter_map(|p| p.exclusion.map(|r| (p.interface.name.clone(), r)))
        .collect()
}

/// Groups of enabled paths that draw from the same uplink (same physical device or VLAN trunk).
pub fn uplink_groups(paths: &[Path]) -> Vec<Vec<String>> {
    let mut groups: HashMap<&str, Vec<String>> = HashMap::new();
    for p in active_paths(paths) {
        groups.entry(p.uplink_group.as_str()).or_default().push(p.id.clone());
    }
    let mut out: Vec<Vec<String>> = groups.into_values().filter(|g| g.len() > 1).collect();
    for g in &mut out {
        g.sort();
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Cidr;

    fn itf(index: u32, name: &str, kind: LinkKind) -> Interface {
        Interface {
            index,
            name: name.into(),
            kind,
            up: true,
            carrier: true,
            mtu: 1500,
            has_default_route: true,
            addrs: vec![Cidr { addr: "192.168.1.10".parse().unwrap(), prefix: 24 }],
            gateways: vec!["192.168.1.1".parse().unwrap()],
            ..Default::default()
        }
    }

    fn cfg() -> Config {
        Config::default()
    }

    #[test]
    fn skips_loopback_and_explains_exclusions() {
        let inv = vec![
            Interface { index: 1, name: "lo".into(), kind: LinkKind::Loopback, up: true, carrier: true, ..Default::default() },
            Interface { index: 2, name: "docker0".into(), kind: LinkKind::Virtual, up: true, carrier: true, addrs: vec![Cidr { addr: "172.17.0.1".parse().unwrap(), prefix: 16 }], ..Default::default() },
            Interface { index: 3, name: "eth1".into(), kind: LinkKind::Lan, up: false, carrier: false, ..Default::default() },
            itf(4, "eth0", LinkKind::Lan),
        ];
        let paths = build_paths(&inv, &cfg());
        assert!(!paths.iter().any(|p| p.interface.name == "lo"));
        let by: HashMap<_, _> = paths.iter().map(|p| (p.interface.name.as_str(), p)).collect();
        assert_eq!(by["docker0"].exclusion, Some(ExclusionReason::NoDefaultRoute));
        assert_eq!(by["eth1"].exclusion, Some(ExclusionReason::LinkDown));
        assert_eq!(by["eth0"].exclusion, None);
        assert_eq!(paths[0].interface.name, "eth0", "usable paths sort first");
    }

    #[test]
    fn tunnels_start_disabled_until_enabled() {
        let inv = vec![
            itf(2, "wlan0", LinkKind::Wifi),
            Interface { index: 3, name: "tun0".into(), kind: LinkKind::Tunnel, ..itf(3, "tun0", LinkKind::Tunnel) },
        ];
        let paths = build_paths(&inv, &cfg());
        let tun = paths.iter().find(|p| p.interface.name == "tun0").unwrap();
        assert!(!tun.enabled);
        assert_eq!(tun.independence, Independence::TunnelOverUnknownLink);
        assert_eq!(tun.uplink_group, "tunnel:tun0");
        assert_eq!(active_paths(&paths).len(), 1);

        let mut c = cfg();
        c.paths.enable_tunnels = true;
        let paths = build_paths(&inv, &c);
        assert_eq!(active_paths(&paths).len(), 2);

        let mut c = cfg();
        c.paths.overrides.push(PathRule { name: Some("tun0".into()), enabled: Some(true), ..Default::default() });
        assert_eq!(active_paths(&build_paths(&inv, &c)).len(), 2);

        let mut c = cfg();
        c.paths.overrides.push(PathRule { name: Some("wlan0".into()), enabled: Some(false), ..Default::default() });
        let paths = build_paths(&inv, &c);
        assert!(active_paths(&paths).is_empty(), "a user-disabled path is never active");
    }

    #[test]
    fn hardware_ids_use_mac_and_virtual_uses_name() {
        let mut physical = itf(2, "enp3s0", LinkKind::Lan);
        physical.mac = Some("aa:bb:cc:dd:ee:ff".into());
        assert_eq!(stable_id(&physical), "mac-aabbccddeeff");
        let mut bridge = itf(5, "br0", LinkKind::Virtual);
        bridge.mac = Some("aa:bb:cc:dd:ee:ff".into());
        assert_eq!(stable_id(&bridge), "name-br0");
        let mut tun = itf(9, "wg0", LinkKind::Tunnel);
        tun.mac = None;
        assert_eq!(stable_id(&tun), "name-wg0");
    }

    #[test]
    fn exclusion_list_wins_over_rules() {
        let inv = vec![itf(2, "wlan0", LinkKind::Wifi), itf(3, "eth0", LinkKind::Lan)];
        let mut c = cfg();
        c.paths.exclude = vec!["wlan0".into()];
        let paths = build_paths(&inv, &c);
        let wlan = paths.iter().find(|p| p.interface.name == "wlan0").unwrap();
        assert!(!wlan.enabled, "excluded paths are disabled");
        assert_eq!(active_paths(&paths).len(), 1);
    }

    #[test]
    fn numbers_labels_only_when_ambiguous() {
        let inv = vec![itf(2, "eth0", LinkKind::Lan), itf(3, "eth1", LinkKind::Lan), itf(4, "wlan0", LinkKind::Wifi)];
        let paths = build_paths(&inv, &cfg());
        let label = |n: &str| paths.iter().find(|p| p.interface.name == n).unwrap().label.clone();
        assert_eq!(label("eth0"), "Ethernet 1");
        assert_eq!(label("eth1"), "Ethernet 2");
        assert_eq!(label("wlan0"), "Wi-Fi");
        let paths = build_paths(&[itf(2, "eth0", LinkKind::Lan)], &cfg());
        assert_eq!(paths[0].label, "Ethernet");
    }

    #[test]
    fn shared_gateway_marks_both_paths() {
        let mut a = itf(2, "eth0", LinkKind::Lan);
        a.gateways = vec!["192.168.1.1".parse().unwrap()];
        a.gateway_mac = Some("aa:aa:aa:aa:aa:aa".into());
        let mut b = itf(3, "wlan0", LinkKind::Wifi);
        b.gateways = vec!["192.168.1.1".parse().unwrap()];
        b.gateway_mac = Some("aa:aa:aa:aa:aa:aa".into());
        let paths = build_paths(&[a, b], &cfg());
        assert!(paths.iter().all(|p| p.independence == Independence::SharedGateway));
    }

    #[test]
    fn vlans_on_one_card_share_an_uplink_group() {
        let mut base = itf(2, "enp1s0", LinkKind::Lan);
        base.addrs.clear();
        base.has_default_route = false;
        base.mac = Some("11:22:33:44:55:66".into());
        let v10 = Interface { index: 10, name: "enp1s0.10".into(), kind: LinkKind::Virtual, parent: Some("enp1s0".into()), ..itf(10, "enp1s0.10", LinkKind::Lan) };
        let v20 = Interface { index: 11, name: "enp1s0.20".into(), kind: LinkKind::Virtual, parent: Some("enp1s0".into()), ..itf(11, "enp1s0.20", LinkKind::Lan) };
        let paths = build_paths(&[base, v10, v20], &cfg());
        let group = |n: &str| paths.iter().find(|p| p.interface.name == n).unwrap().uplink_group.clone();
        assert_eq!(group("enp1s0.10"), "mac:11:22:33:44:55:66");
        assert_eq!(group("enp1s0.20"), "mac:11:22:33:44:55:66");
        let groups = uplink_groups(&paths);
        assert_eq!(groups, vec![vec!["name-enp1s0.10".to_string(), "name-enp1s0.20".to_string()]]);
    }

    #[test]
    fn aliases_come_from_os_then_rules() {
        let mut a = itf(2, "eth0", LinkKind::Lan);
        a.alias = Some("Uplink A".into());
        let mut c = cfg();
        c.paths.overrides.push(PathRule { name: Some("eth0".into()), alias: Some("Rule alias".into()), ..Default::default() });
        let paths = build_paths(&[a], &c);
        assert_eq!(paths[0].label, "Uplink A", "OS alias wins over rules");
    }
}
