//! Shared VLAN and spanning-tree configuration for physical and aggregate ports.
use crate::{Arg, Mode, handlers::*, session::apply_vlan_list};
use sund_devices::{PortMode, switch_kernel::SwitchKernel};

pub const ROUTED: u16 = 570;
pub const BRIDGED: u16 = 571;
use sund_devices::svi::Routed;
pub fn convert(k: &mut SwitchKernel, i: u16, route: bool) -> Result<(), String> {
    let s = k.svis.as_mut().ok_or("Requires a multilayer switch")?;
    let p = &mut k.ports[i as usize];
    if p.routed == route {
        return Ok(());
    }
    if k.channels.config.contains_key(&i) {
        return Err("Remove channel-group first".into());
    }
    if k.mac_table
        .values()
        .any(|e| e.port == i && e.entry_type == "STATIC")
    {
        return Err("Remove static MAC entries first".into());
    }
    if route {
        if !k.snooping.guard.port_config(i).is_empty()
            || p.storm.is_some()
            || p.security.is_some()
            || p.policy != Default::default()
            || p.dtp.dynamic.is_some()
            || p.tunnel
            || p.voice.is_some()
            || p.qinq
            || p.path_cost.is_some()
            || k.snooping.trusted.contains(&i)
            || p.bpdu_disabled.is_some()
        {
            return Err("Remove Layer 2 policies first".into());
        }
        s.allocate(Routed::Physical(i), p.name.clone(), p.bandwidth_bps);
    } else if s.configured(Routed::Physical(i)) {
        return Err("Remove routed interface configuration first".into());
    }
    if let Some(&idx) = s.routed.get(&Routed::Physical(i)) {
        s.stack.interface_mut(idx).unwrap().admin_up = false;
    }
    p.mode = PortMode::Access(1);
    p.dtp = Default::default();
    k.snooping.forget(i);
    p.routed = route;
    k.tree.invalidate(i);
    k.topology_change();
    Ok(())
}

pub fn number(name: &str) -> Option<u16> {
    let name = name.to_ascii_lowercase();
    name.strip_prefix("port-channel")
        .or_else(|| name.strip_prefix("po"))?
        .parse()
        .ok()
}

pub fn detail(k: &SwitchKernel, g: u16) -> Option<String> {
    let members = k.channels.members(g);
    let first = &k.ports[*members.first()? as usize];
    let active = members
        .iter()
        .filter(|&&i| k.channels.logical(i).is_some())
        .count();
    let minimum = k.channels.minimum.get(&g).copied().unwrap_or(1);
    let state = if k.channels.disabled.contains(&g) {
        "administratively down"
    } else if active == 0 {
        "down"
    } else {
        "up"
    };
    let names = members
        .iter()
        .map(|&i| k.ports[i as usize].name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let vlan = if first.routed {
        "routed".into()
    } else {
        match &first.mode {
            PortMode::Access(v) => format!("access VLAN {v}"),
            PortMode::Trunk { native, allowed } => format!(
                "trunk, native VLAN {native}, {} allowed VLANs",
                allowed.len()
            ),
        }
    };
    Some(format!(
        "Port-channel{g} is {state}, {active}/{} bundled, {vlan}, members: {names}, minimum links {minimum}",
        members.len()
    ))
}

pub fn configure(k: &mut SwitchKernel, mode: Mode, h: u16, args: &[Arg]) -> Result<(), String> {
    let members = match mode {
        Mode::Channel(g) => {
            let members = k.channels.members(g);
            if members.is_empty() {
                return Err("Unknown port-channel".into());
            }
            if matches!(h, MIN_LINKS | NO_MIN_LINKS) {
                use sund_devices::lacp::Mode::{Active, Passive};
                if !matches!(k.channels.config[&members[0]].1, Active | Passive) {
                    return Err("Minimum links requires LACP".into());
                }
                let n = if h == NO_MIN_LINKS {
                    1
                } else {
                    args.last()
                        .unwrap()
                        .as_str()
                        .parse::<u16>()
                        .ok()
                        .filter(|&n| n > 0 && usize::from(n) <= k.ports.len())
                        .ok_or("Expected a positive minimum within the switch port count")?
                };
                if n == 1 {
                    k.channels.minimum.remove(&g);
                } else {
                    k.channels.minimum.insert(g, n);
                }
                return Ok(());
            }
            if matches!(h, IF_SHUTDOWN | IF_NO_SHUTDOWN) {
                let changed = if h == IF_SHUTDOWN {
                    k.channels.disabled.insert(g)
                } else {
                    k.channels.disabled.remove(&g)
                };
                if changed {
                    for i in members {
                        k.snooping.forget(i);
                        k.channels.invalidate(i);
                        k.tree.invalidate(i);
                    }
                    k.topology_change();
                }
                return Ok(());
            }
            members
        }
        Mode::IfConfig(i) => {
            if let Some(&(g, _)) = k.channels.config.get(&i) {
                return Err(format!(
                    "Configure Port-channel{g} or remove this member first"
                ));
            }
            vec![i]
        }
        _ => return Err("Select a switch interface".into()),
    };
    if (crate::bridge::EDGE..=crate::bridge::NO_GUARD).contains(&h) {
        return crate::bridge::configure(k, members, h);
    }
    let value = args.last().unwrap().as_str();
    if matches!(h, TREE_COST | NO_TREE_COST) {
        let cost = if h == NO_TREE_COST {
            None
        } else {
            Some(
                value
                    .parse::<u32>()
                    .ok()
                    .filter(|n| (1..=200_000_000).contains(n))
                    .ok_or("Expected a path cost from 1 through 200000000")?,
            )
        };
        for i in members {
            k.ports[i as usize].path_cost = cost;
        }
        return Ok(());
    }
    if h != SW_MODE
        && members
            .iter()
            .any(|&i| k.ports[i as usize].dtp.dynamic.is_some())
    {
        return Err("Select a static mode first".into());
    }
    // Validate on a copy so a malformed incremental VLAN list changes no ports.
    let mut next = k.ports[members[0] as usize].mode.clone();
    let vlan = || {
        value
            .parse::<u16>()
            .ok()
            .filter(|n| (1..=4094).contains(n))
            .ok_or("Invalid VLAN id (1-4094)")
    };
    match h {
        SW_MODE => match value.to_ascii_lowercase().as_str() {
            "access" => {
                if let PortMode::Trunk { native, .. } = next {
                    next = PortMode::Access(native);
                }
            }
            "trunk" => {
                if members.iter().any(|&i| {
                    let p = &k.ports[i as usize];
                    p.security.is_some() || p.voice.is_some() || p.tunnel
                }) {
                    return Err("Disable port security before enabling trunk mode".into());
                }
                if !matches!(next, PortMode::Trunk { .. }) {
                    next = PortMode::Trunk {
                        native: 1,
                        allowed: (1..=4094).collect(),
                    };
                }
            }
            _ => return Err("Invalid switchport mode (access|trunk)".into()),
        },
        SW_ACCESS_VLAN => {
            let v = vlan()?;
            if members.iter().any(|&i| {
                let p = &k.ports[i as usize];
                p.mode != PortMode::Access(v)
                    && p.security.as_ref().is_some_and(|sec| {
                        sec.learned
                            .values()
                            .any(|a| a.kind != sund_devices::secure::Kind::Dynamic)
                    })
            }) {
                return Err("Remove fixed secure addresses before changing VLAN".into());
            }
            if members
                .iter()
                .any(|&i| k.ports[i as usize].voice == Some(v))
            {
                return Err("Voice and data VLAN must differ".into());
            }
            // A client assignment is inactive until VTP installs the VLAN.
            if k.vtp.role != sund_devices::vlan_control::Role::Client
                && let std::collections::btree_map::Entry::Vacant(entry) = k.vlans.entry(v)
            {
                entry.insert(format!("VLAN{v:04}"));
                k.vtp.edited();
            }
            next = PortMode::Access(v);
        }
        SW_TRUNK_NATIVE | SW_TRUNK_ALLOWED => {
            let PortMode::Trunk { native, allowed } = &mut next else {
                return Err("Port is not in trunk mode".into());
            };
            if h == SW_TRUNK_NATIVE {
                *native = vlan()?;
            } else {
                apply_vlan_list(value, allowed)?;
            }
        }
        _ => return Err("Unsupported switchport operation".into()),
    }
    if k.mac_table
        .values()
        .any(|e| e.entry_type == "STATIC" && members.contains(&e.port) && !next.carries(e.vlan))
    {
        return Err("Remove static MAC entries first".into());
    }
    for i in members {
        let p = &mut k.ports[i as usize];
        if h == SW_MODE {
            p.dtp.dynamic = None;
            p.dtp.peer = None;
            p.tunnel = false;
            if matches!(next, PortMode::Access(_)) {
                p.qinq = false;
            }
        }
        if p.mode != next {
            k.multicast.forget(i);
            k.snooping.forget(i);
            p.mode = next.clone();
            if let Some(sec) = &mut p.security {
                sec.reset_dynamic();
            }
            k.mac_table
                .retain(|_, e| e.port != i || e.entry_type == "STATIC");
            k.sync_secure(i, Default::default());
        }
    }
    Ok(())
}
