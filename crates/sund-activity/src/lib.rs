//! Local educational activities evaluated against simulated state.
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

use sund_devices::Pc;
use sund_sim::Network;
mod services;

/// One task of an activity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Task {
    GuardedAccess {
        device: String,
        interface: String,
        vlan: u16,
    },
    DiscoveryNeighbor {
        device: String,
        interface: String,
        protocol: String,
        neighbor: String,
    },
    EtherChannel {
        device: String,
        group: u16,
        mode: String,
        members: u16,
    },
    OspfElection {
        device: String,
        interface: String,
        dr: Ipv4Addr,
        bdr: Ipv4Addr,
    },
    OspfRoute {
        device: String,
        destination: Ipv4Addr,
        gateway: Ipv4Addr,
    },
    PatEcho {
        device: String,
        from: String,
        to: Ipv4Addr,
        global: Ipv4Addr,
    },
    Dhcp6Lease {
        device: String,
        server: String,
    },
    Ipv6Echo {
        device: String,
        to: std::net::Ipv6Addr,
    },
    DhcpLease {
        device: String,
        server: Ipv4Addr,
        gateway: Ipv4Addr,
    },
    DnsAnswer {
        device: String,
        name: String,
        address: Ipv4Addr,
    },
    AclDeny {
        device: String,
        list: u16,
        from: String,
        to: Ipv4Addr,
    },
    MstRoot {
        device: String,
        vlan: u16,
        instance: u16,
    },
    VtpLearned {
        device: String,
        domain: String,
        vlan: u16,
    },
    VoiceVlan {
        device: String,
        interface: String,
        vlan: u16,
    },
    TunnelVlan {
        device: String,
        interface: String,
        vlan: u16,
    },
    StpRoot {
        device: String,
    },
    StpProtection {
        device: String,
        interface: String,
        state: String,
    },
    StpAlternate {
        device: String,
        interface: String,
    },
    AccessVlan {
        device: String,
        interface: String,
        vlan: u16,
    },
    TrunkVlan {
        device: String,
        interface: String,
        vlan: u16,
    },
    PortSecurity {
        device: String,
        interface: String,
        maximum: u16,
    },
    Route {
        device: String,
        destination: Ipv4Addr,
        gateway: Ipv4Addr,
    },
    /// `from` must be able to reach `to` with the given success rate.
    Connectivity {
        /// Source device name.
        from: String,
        /// Destination address.
        to: Ipv4Addr,
        /// Minimum success percentage (0-100).
        min_success_pct: u32,
    },
    /// A device interface must have an address in a subnet.
    InterfaceAddress {
        /// Device name.
        device: String,
        /// Interface name.
        interface: String,
        /// Expected network prefix.
        network: Ipv4Addr,
        /// Expected mask.
        mask: Ipv4Addr,
    },
}

/// The assessment outcome of one task.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskResult {
    /// Whether the criterion held.
    pub passed: bool,
    /// Human-readable evidence.
    pub detail: String,
}

/// Evaluates a task list against the current simulation state.
pub fn evaluate(net: &mut Network, tasks: &[Task]) -> Vec<TaskResult> {
    let mut results = Vec::new();
    for task in tasks {
        let result = match task {
            Task::GuardedAccess {
                device,
                interface,
                vlan,
            } => {
                let passed = net
                    .node_by_name(device)
                    .and_then(|id| net.device_as::<sund_devices::Switch>(id))
                    .is_some_and(|sw| {
                        let k = &sw.kernel;
                        let Some(i) = k.port_by_name(interface) else {
                            return false;
                        };
                        let p = &k.ports[i as usize];
                        let snoop = &k.snooping;
                        let g = &snoop.guard;
                        p.is_forwarding()
                            && p.carries(*vlan)
                            && k.vlans.contains_key(vlan)
                            && snoop.enabled
                            && snoop.vlans.contains(vlan)
                            && !snoop.trusted.contains(&i)
                            && g.source.contains(&i)
                            && g.ra.contains(&i)
                            && g.dai.contains(vlan)
                            && !g.arp_trust.contains(&i)
                            && snoop.bindings.iter().any(|(&(v, mac), &(_, port, end))| {
                                v == *vlan
                                    && port == i
                                    && end > net.now().as_duration()
                                    && p.security
                                        .as_ref()
                                        .is_some_and(|sec| sec.learned.keys().any(|m| m.0 == mac))
                            })
                    });
                TaskResult {
                    passed,
                    detail: format!(
                        "{device} {interface} VLAN {vlan} secured DHCP binding with DAI, IPv4 and RA guards: {passed}"
                    ),
                }
            }
            Task::DiscoveryNeighbor {
                device,
                interface,
                protocol,
                neighbor,
            } => {
                let passed = net
                    .node_by_name(device)
                    .and_then(|id| net.device_as::<sund_devices::Switch>(id))
                    .is_some_and(|sw| {
                        let Some(i) = sw.kernel.port_by_name(interface) else {
                            return false;
                        };
                        sw.kernel.ports[i as usize].is_forwarding()
                            && sw.discovery.neighbors.iter().any(|(&(p, j), n)| {
                                i == j
                                    && p.name().eq_ignore_ascii_case(protocol)
                                    && n.system == *neighbor
                                    && n.expires > net.now().as_duration()
                            })
                    });
                TaskResult {
                    passed,
                    detail: format!(
                        "{device} {interface} received {protocol} from {neighbor}: {passed}"
                    ),
                }
            }
            Task::OspfElection {
                device,
                interface,
                dr,
                bdr,
            } => {
                let observe = || {
                    let id = net.node_by_name(device)?;
                    let stack = if let Some(r) = net.device_as::<sund_devices::Router>(id) {
                        &r.stack
                    } else {
                        &net.device_as::<sund_devices::Switch>(id)?
                            .kernel
                            .svis
                            .as_ref()?
                            .stack
                    };
                    let port = stack.logical_port(interface)?;
                    let p = stack.ospf.as_ref()?;
                    let state = p.elections.get(&port)?;
                    let local = stack.interface(port)?.ip?;
                    let full = |addr| {
                        addr == local
                            || p.neighbors
                                .get(&(port, addr))
                                .is_some_and(|n| n.state() == "Full")
                    };
                    let attached = p.network_database().any(|(d, _, members)| {
                        d == state.dr && members.contains(&p.id.unwrap_or(Ipv4Addr::UNSPECIFIED))
                    });
                    Some((
                        state.dr,
                        state.bdr,
                        !state.waiting && full(state.dr) && full(state.bdr) && attached,
                    ))
                };
                let actual = observe();
                TaskResult {
                    passed: actual == Some((*dr, *bdr, true)),
                    detail: match actual {
                        Some((d, b, ready)) => format!(
                            "{device} {interface} DR {d} BDR {b}, adjacencies and transit membership {ready} (expected {dr} and {bdr})"
                        ),
                        None => format!("{device} {interface} has no active broadcast election"),
                    },
                }
            }
            Task::PatEcho {
                device,
                from,
                to,
                global,
            } => {
                let mut probe = || -> Option<bool> {
                    let router = net.node_by_name(device)?;
                    let node = net.node_by_name(from)?;
                    let src = net.device_as::<Pc>(node)?.stack.interface(0)?.ip?;
                    let session = net.act_on_device(node, |d, ctx| {
                        d.as_any_mut().downcast_mut::<Pc>()?.ping(ctx, *to).ok()
                    })??;
                    if !net.run_until_done(100_000, |n| {
                        n.device_as::<Pc>(node).is_some_and(|pc| {
                            !pc.stack.ping_sessions.iter().any(|s| s.id == session)
                        })
                    }) {
                        return None;
                    }
                    let result = net.device_as::<Pc>(node)?.stack.last_outcome_for(*to)?;
                    let nat = net
                        .device_as::<sund_devices::Router>(router)?
                        .stack
                        .nat
                        .as_ref()?;
                    Some(
                        result.sent == 4
                            && result.received == 4
                            && nat.entries(net.now().as_duration()).any(|(_, b)| {
                                b.global == *global
                                    && b.flow.local == src
                                    && b.flow.peer == *to
                                    && b.flow.protocol == 1
                                    && b.flow.port == session as u16
                            }),
                    )
                };
                TaskResult {
                    passed: probe() == Some(true),
                    detail: format!(
                        "PAT {from} via {device} ({global}) to {to}, four replies and matching ICMP translation required"
                    ),
                }
            }
            Task::Dhcp6Lease { device, server } => {
                let now = net.now().as_duration();
                let bound = (|| {
                    let pc = &net.device_as::<Pc>(net.node_by_name(device)?)?.stack;
                    let v = pc.v6.as_ref()?;
                    let (addr, id, until) = v.client.as_ref()?.binding?;
                    let router = &net
                        .device_as::<sund_devices::Router>(net.node_by_name(server)?)?
                        .stack;
                    let pool = router.v6.as_ref()?.pool.as_ref()?;
                    let client = pc.interface(0)?.mac;
                    let matches = until > now
                        && v.addresses.get(&0)?.0 == addr
                        && router.interface(pool.interface?)?.mac == id
                        && pool.bindings(now).any(|(m, a, _)| m == client && a == addr);
                    matches.then_some(addr)
                })();
                TaskResult {
                    passed: bound.is_some(),
                    detail: match bound {
                        Some(addr) => format!("{device} holds {addr} from {server}"),
                        None => {
                            format!("No matching active DHCPv6 binding for {device} on {server}")
                        }
                    },
                }
            }
            Task::Ipv6Echo { device, to } => {
                let result = net
                    .node_by_name(device)
                    .ok_or("Unknown device")
                    .and_then(|n| sund_devices::ipv6::ping(net, n, *to, 4));
                TaskResult {
                    passed: result == Ok(4),
                    detail: match result {
                        Ok(n) => format!("{device} reached {to} on {n}/4 ICMPv6 probes"),
                        Err(e) => e.to_owned(),
                    },
                }
            }
            Task::DhcpLease {
                device,
                server,
                gateway,
            } => services::lease(net, device, *server, *gateway),
            Task::DnsAnswer {
                device,
                name,
                address,
            } => services::dns(net, device, name, *address),
            Task::AclDeny {
                device,
                list,
                from,
                to,
            } => acl_probe(net, device, *list, from, *to),
            Task::EtherChannel {
                device,
                group,
                mode,
                members,
            } => {
                let count = net
                    .node_by_name(device)
                    .and_then(|id| net.device_as::<sund_devices::Switch>(id))
                    .map_or(0, |s| {
                        let ch = &s.kernel.channels;
                        ch.members(*group)
                            .into_iter()
                            .filter(|&i| ch.config[&i].1.name() == mode && ch.logical(i).is_some())
                            .count()
                    });
                TaskResult {
                    passed: count >= usize::from(*members),
                    detail: format!(
                        "{device} Po{group} {mode} · {count}/{members} required members bundled"
                    ),
                }
            }
            Task::MstRoot {
                device,
                vlan,
                instance,
            } => {
                let k = net
                    .node_by_name(device)
                    .and_then(|id| net.device_as::<sund_devices::Switch>(id))
                    .map(|s| &s.kernel);
                let live = k.and_then(|k| {
                    let t = k.tree.instance(*vlan)?;
                    if !k.tree.mst
                        || k.tree.mapping(*vlan) != *instance
                        || !k.vlans.contains_key(vlan)
                    {
                        return None;
                    }
                    let mac = k.ports.first()?.mac;
                    Some((
                        t.root?,
                        t.id(mac),
                        t.ports.iter().any(|(&i, p)| {
                            p.state == sund_devices::stp::State::Forwarding
                                && k.ports[i as usize].carries(*vlan)
                        }),
                    ))
                });
                TaskResult{passed:live.is_some_and(|(root,ours,forwarding)|root==ours&&forwarding),detail:live.map_or_else(||format!("{device} VLAN {vlan} has no active MST{instance} mapping"),|(root,_,forwarding)|format!("{device} VLAN {vlan} MST{instance} root {root:016x} forwarding {forwarding}"))}
            }
            Task::VtpLearned {
                device,
                domain,
                vlan,
            } => {
                let k = net
                    .node_by_name(device)
                    .and_then(|id| net.device_as::<sund_devices::Switch>(id))
                    .map(|s| &s.kernel);
                TaskResult {
                    passed: k.is_some_and(|k| {
                        k.vtp.role == sund_devices::vlan_control::Role::Client
                            && k.vtp.domain == *domain
                            && k.vtp.accepted > 0
                            && k.vlans.contains_key(vlan)
                    }),
                    detail: k.map_or_else(
                        || "Unknown switch".into(),
                        |k| {
                            format!(
                                "{device} domain {} revision {} updates {} VLAN {vlan} present {}",
                                k.vtp.domain,
                                k.vtp.revision,
                                k.vtp.accepted,
                                k.vlans.contains_key(vlan)
                            )
                        },
                    ),
                }
            }
            Task::StpRoot { device } => {
                let tree = net
                    .node_by_name(device)
                    .and_then(|id| net.device_as::<sund_devices::Switch>(id))
                    .map(|s| &s.kernel);
                let root = tree.and_then(|k| k.tree.root);
                let passed = tree.is_some_and(|k| {
                    k.ports
                        .first()
                        .is_some_and(|p| Some(k.tree.id(p.mac)) == root)
                        && k.tree
                            .ports
                            .values()
                            .any(|p| p.state == sund_devices::stp::State::Forwarding)
                });
                TaskResult {
                    passed,
                    detail: format!(
                        "{device} root check · {}",
                        root.map_or_else(
                            || "no active tree".into(),
                            |id| format!("root {id:016x}")
                        )
                    ),
                }
            }
            Task::OspfRoute {
                device,
                destination,
                gateway,
            }
            | Task::Route {
                device,
                destination,
                gateway,
            } => {
                let route = net
                    .node_by_name(device)
                    .and_then(|id| {
                        net.act_on_device(id, |d, c| {
                            if let Some(router) = d.as_any().downcast_ref::<sund_devices::Router>()
                            {
                                return router.stack.lookup_route(*destination);
                            }
                            let sw = d.as_any_mut().downcast_mut::<sund_devices::Switch>()?;
                            sw.kernel.sync_svis(c);
                            let stack = &sw.kernel.svis.as_ref()?.stack;
                            if stack.forwarding {
                                stack.lookup_route(*destination)
                            } else {
                                None
                            }
                        })
                    })
                    .flatten();
                TaskResult {
                    passed: route.as_ref().is_some_and(|r| {
                        r.gateway == Some(*gateway)
                            && (!matches!(task, Task::OspfRoute { .. })
                                || r.kind == sund_devices::RouteKind::Ospf)
                    }),
                    detail: format!(
                        "{device} → {destination}: {}",
                        route.map_or_else(
                            || "no route".into(),
                            |r| format!("{:?} {}", r.kind, r.summary())
                        )
                    ),
                }
            }
            Task::VoiceVlan {
                device, interface, ..
            }
            | Task::TunnelVlan {
                device, interface, ..
            }
            | Task::StpProtection {
                device, interface, ..
            }
            | Task::StpAlternate { device, interface }
            | Task::AccessVlan {
                device, interface, ..
            }
            | Task::TrunkVlan {
                device, interface, ..
            }
            | Task::PortSecurity {
                device, interface, ..
            } => {
                use sund_devices::PortMode;
                let port = net
                    .node_by_name(device)
                    .and_then(|id| net.device_as::<sund_devices::Switch>(id))
                    .and_then(|s| {
                        let index = s.kernel.port_by_name(interface)?;
                        Some((&s.kernel, &s.kernel.ports[index as usize]))
                    });
                match port {
                    None => TaskResult {
                        passed: false,
                        detail: format!("{device} {interface} not found"),
                    },
                    Some((kernel, p)) => {
                        let (ok, evidence) = match task {
                            Task::StpProtection { state, .. } => {
                                let segment = kernel
                                    .channels
                                    .logical(p.index)
                                    .and_then(|i| kernel.tree.ports.get(&i));
                                let actual = if p.bpdu_disabled.is_some() {
                                    "err-disabled"
                                } else if let Some(reason) = segment.and_then(|s| s.inconsistent) {
                                    reason.name()
                                } else if p.is_forwarding()
                                    && p.policy.portfast
                                    && segment.is_none_or(|s| s.edge)
                                {
                                    "portfast"
                                } else {
                                    "normal"
                                };
                                (state == actual && actual != "normal", actual.into())
                            }
                            Task::StpAlternate { .. } => {
                                let segment = kernel.tree.ports.get(&p.index);
                                (
                                    segment.is_some_and(|s| {
                                        s.role == sund_devices::stp::Role::Alternate
                                            && s.state == sund_devices::stp::State::Blocking
                                    }),
                                    segment.map_or_else(
                                        || "No bridge peer".into(),
                                        |s| format!("STP {:?} {:?}", s.role, s.state),
                                    ),
                                )
                            }
                            Task::VoiceVlan { vlan, .. } => (
                                p.is_forwarding()
                                    && p.voice == Some(*vlan)
                                    && kernel.vlans.contains_key(vlan),
                                format!("voice VLAN {:?}", p.voice),
                            ),
                            Task::TunnelVlan { vlan, .. } => (
                                p.is_forwarding()
                                    && p.tunnel
                                    && p.mode == PortMode::Access(*vlan)
                                    && kernel.vlans.contains_key(vlan),
                                format!("tunnel {} {:?}", p.tunnel, p.mode),
                            ),
                            Task::AccessVlan { vlan, .. } => (
                                !p.routed
                                    && p.mode == PortMode::Access(*vlan)
                                    && kernel.vlans.contains_key(vlan),
                                format!("access VLAN {vlan}"),
                            ),
                            Task::TrunkVlan { vlan, .. } => (
                                matches!(p.mode, PortMode::Trunk { .. })
                                    && p.mode.carries(*vlan)
                                    && kernel.vlans.contains_key(vlan),
                                format!("trunk carries VLAN {vlan}"),
                            ),
                            Task::PortSecurity { maximum, .. } => (
                                p.security
                                    .as_ref()
                                    .is_some_and(|sec| sec.maximum == *maximum),
                                format!("secure maximum {maximum}"),
                            ),
                            _ => unreachable!(),
                        };
                        TaskResult {
                            passed: ok
                                && (p.is_forwarding()
                                    || matches!(task, Task::StpProtection { .. })),
                            detail: format!(
                                "{device} {} · {evidence} · {} · port {}",
                                p.name,
                                if ok { "matches" } else { "does not match" },
                                if !p.is_forwarding() {
                                    "disabled"
                                } else if kernel.tree.forwarding(p.index) {
                                    "forwarding"
                                } else {
                                    "held by STP"
                                }
                            ),
                        }
                    }
                }
            }
            Task::Connectivity {
                from,
                to,
                min_success_pct,
            } => {
                let node = net.node_by_name(from);
                match node {
                    Some(node) => {
                        let started = net
                            .act_on_device(node, |dev, ctx| {
                                dev.as_any_mut().downcast_mut::<Pc>()?.ping(ctx, *to).ok()
                            })
                            .flatten();
                        let outcome = if started.is_some_and(|id| {
                            net.run_until_done(100_000, |n| {
                                n.device_as::<Pc>(node).is_some_and(|pc| {
                                    !pc.stack.ping_sessions.iter().any(|p| p.id == id)
                                })
                            })
                        }) {
                            net.act_on_device(node, |dev, _ctx| {
                                dev.as_any()
                                    .downcast_ref::<Pc>()
                                    .and_then(|pc| pc.stack.last_outcome_for(*to).cloned())
                            })
                            .flatten()
                        } else {
                            None
                        };
                        match outcome {
                            Some(o) => {
                                let pct = if o.sent == 0 {
                                    0
                                } else {
                                    o.received * 100 / o.sent
                                };
                                TaskResult {
                                    passed: pct >= *min_success_pct,
                                    detail: format!(
                                        "ping {from} -> {to}: {pct}% success (need {min_success_pct}%)"
                                    ),
                                }
                            }
                            None => TaskResult {
                                passed: false,
                                detail: format!(
                                    "ping {from} -> {to}: no outcome (device not a PC?)"
                                ),
                            },
                        }
                    }
                    None => TaskResult {
                        passed: false,
                        detail: format!("device '{from}' not found"),
                    },
                }
            }
            Task::InterfaceAddress {
                device,
                interface,
                network,
                mask,
            } => {
                let node = net.node_by_name(device);
                let found = node.and_then(|node| {
                    net.device(node).and_then(|d| {
                        // Router or PC: inspect the IP stack interfaces.
                        let stack: Option<&sund_devices::ip_stack::IpStack> =
                            if let Some(r) = d.as_any().downcast_ref::<sund_devices::Router>() {
                                Some(&r.stack)
                            } else {
                                d.as_any().downcast_ref::<Pc>().map(|pc| &pc.stack)
                            };
                        stack.and_then(|s| {
                            s.logical_port(interface).and_then(|port| s.interface(port))
                        })
                    })
                });
                match found {
                    Some(iface) => match (iface.ip, iface.mask) {
                        (Some(ip), Some(m)) => {
                            let ok = *mask == m
                                && applies(*network, *mask, ip)
                                && applies(ip, m, *network);
                            TaskResult {
                                passed: ok,
                                detail: format!("{device} {interface} = {ip}/{m}"),
                            }
                        }
                        _ => TaskResult {
                            passed: false,
                            detail: format!("{device} {interface} has no address"),
                        },
                    },
                    None => TaskResult {
                        passed: false,
                        detail: format!("{device} {interface} not found"),
                    },
                }
            }
        };
        results.push(result);
    }
    results
}

/// `true` if `ip` is within `network/mask`.
fn applies(network: Ipv4Addr, mask: Ipv4Addr, ip: Ipv4Addr) -> bool {
    let (n, m, i) = (network.octets(), mask.octets(), ip.octets());
    (0..4).all(|k| i[k] & m[k] == n[k] & m[k])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_checks_networks() {
        assert!(applies(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(192, 168, 1, 55)
        ));
        assert!(!applies(
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(192, 168, 2, 55)
        ));
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Objective {
    pub title: String,
    pub points: u16,
    #[serde(default)]
    pub requires: Option<usize>,
    #[serde(default)]
    pub hint: String,
    pub check: Task,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Activity {
    pub instructions: String,
    pub objectives: Vec<Objective>,
    #[serde(default)]
    pub feedback: String,
    #[serde(default)]
    pub best: u32,
    #[serde(default)]
    pub attempts: u32,
}
impl Activity {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.objectives.is_empty() || self.objectives.len() > 128 {
            return Err("Expected 1–128 objectives");
        }
        for (i, o) in self.objectives.iter().enumerate() {
            if o.points == 0 || o.title.trim().is_empty() {
                return Err("Each objective needs a title and positive weight");
            }
            if o.requires.is_some_and(|j| j >= i) {
                return Err("A prerequisite must be an earlier objective");
            }
            match &o.check {
                Task::GuardedAccess {
                    interface, vlan, ..
                } if interface.trim().is_empty() || !(1..=4094).contains(vlan) => {
                    return Err("Expected an access port and VLAN 1-4094");
                }
                Task::DiscoveryNeighbor {
                    interface,
                    neighbor,
                    protocol,
                    ..
                } if interface.trim().is_empty()
                    || neighbor.trim().is_empty()
                    || !matches!(protocol.as_str(), "cdp" | "lldp") =>
                {
                    return Err("Expected a switch port, neighbor and cdp or lldp");
                }
                Task::MstRoot { vlan, instance, .. }
                    if !(1..=4094).contains(vlan) || *instance > 4094 =>
                {
                    return Err("Expected VLAN 1-4094 and instance 0-4094");
                }
                Task::StpProtection {
                    state, interface, ..
                } if interface.trim().is_empty()
                    || !matches!(
                        state.as_str(),
                        "err-disabled"
                            | "root-inconsistent"
                            | "loop-inconsistent"
                            | "PVID-inconsistent"
                            | "portfast"
                    ) =>
                {
                    return Err(
                        "Expected an interface and a supported spanning-tree protection state",
                    );
                }
                Task::OspfElection {
                    dr, bdr, interface, ..
                } if dr == bdr
                    || interface.trim().is_empty()
                    || [dr, bdr]
                        .iter()
                        .any(|a| a.is_broadcast() || a.is_multicast() || a.is_unspecified()) =>
                {
                    return Err(
                        "Expected an interface and two distinct unicast election addresses",
                    );
                }
                Task::EtherChannel {
                    group,
                    mode,
                    members,
                    ..
                } => {
                    if !(1..=4096).contains(group)
                        || *members == 0
                        || sund_devices::lacp::Mode::named(mode).is_none()
                    {
                        return Err(
                            "Expected a valid channel group, mode and positive member count",
                        );
                    }
                }
                Task::AclDeny { list, .. } => {
                    sund_devices::acl::extended(*list)?;
                }
                Task::Connectivity {
                    min_success_pct, ..
                } if !(1..=100).contains(min_success_pct) => {
                    return Err("Expected 1–100% connectivity");
                }
                Task::VtpLearned { domain, vlan, .. }
                    if domain.is_empty() || domain.len() > 32 || !(1..=1005).contains(vlan) =>
                {
                    return Err("Expected VTP domain and VLAN 1-1005");
                }
                Task::VoiceVlan { vlan, .. }
                | Task::TunnelVlan { vlan, .. }
                | Task::TrunkVlan { vlan, .. }
                | Task::AccessVlan { vlan, .. }
                | Task::PortSecurity { maximum: vlan, .. }
                    if !(1..=4094).contains(vlan) =>
                {
                    return Err("Expected a value in 1–4094");
                }
                _ => {}
            }
        }
        if self.best > self.total() {
            return Err("Invalid saved score");
        }
        Ok(())
    }
    pub fn total(&self) -> u32 {
        self.objectives.iter().map(|o| o.points as u32).sum()
    }
    /// Grade a private copy. Probes cannot populate the student's ARP or MAC tables.
    pub fn grade(&mut self, net: &Network) -> Result<String, &'static str> {
        self.validate()?;
        let mut trial = net.fork();
        if trial.devices().any(|(_, d)| {
            d.as_any()
                .downcast_ref::<Pc>()
                .is_some_and(|p| p.stack.v6.as_ref().is_some_and(|v| v.auto))
                || d.as_any()
                    .downcast_ref::<sund_devices::Switch>()
                    .is_some_and(|s| {
                        !s.discovery.enabled.is_empty()
                            || !s.kernel.tree.ports.is_empty()
                            || s.kernel
                                .svis
                                .as_ref()
                                .is_some_and(|s| s.stack.rip.is_some() || s.stack.ospf.is_some())
                    })
                || d.as_any()
                    .downcast_ref::<sund_devices::Router>()
                    .is_some_and(|r| r.stack.rip.is_some() || r.stack.ospf.is_some())
        }) && !trial.run_bounded(std::time::Duration::from_secs(60), 100_000)
        {
            return Err("Activity exceeded the convergence event budget");
        }
        let mut passed: Vec<bool> = vec![];
        let mut score = 0;
        let mut lines = vec![];
        for (i, o) in self.objectives.iter().enumerate() {
            let result = if o.requires.is_some_and(|j| !passed[j]) {
                TaskResult {
                    passed: false,
                    detail: "prerequisite incomplete".into(),
                }
            } else {
                evaluate(&mut trial, std::slice::from_ref(&o.check))
                    .pop()
                    .unwrap()
            };
            passed.push(result.passed);
            let earned = if result.passed { o.points } else { 0 };
            score += u32::from(earned);
            let hint = if result.passed { "" } else { &o.hint };
            lines.push(format!(
                "{}. {}  {earned}/{}\n{} {hint}",
                i + 1,
                o.title,
                o.points,
                result.detail
            ));
        }
        self.best = self.best.max(score);
        self.attempts = self.attempts.saturating_add(1);
        Ok(format!(
            "Score {score}/{} · best {} · attempt {}\n\n{}\n{}",
            self.total(),
            self.best,
            self.attempts,
            lines.join("\n\n"),
            self.feedback
        ))
    }
}

fn acl_probe(net: &mut Network, device: &str, list: u16, from: &str, to: Ipv4Addr) -> TaskResult {
    use sund_devices::{Router, acl::DenyProbe};
    let mut probe = || -> Option<(u32, u32, u32)> {
        let router = net.node_by_name(device)?;
        let node = net.node_by_name(from)?;
        let src = net.device_as::<Pc>(node)?.stack.interface(0)?.ip?;
        net.device_as::<Router>(router)?
            .stack
            .filters
            .as_ref()?
            .lists
            .get(&list)?;
        let session = net.act_on_device(node, |d, ctx| {
            d.as_any_mut().downcast_mut::<Pc>()?.ping(ctx, to).ok()
        })??;
        net.device_as_mut::<Router>(router)?
            .stack
            .filters
            .as_mut()?
            .probe = Some(DenyProbe {
            src,
            dst: to,
            session: session as u16,
            list,
            hits: 0,
        });
        let done = net.run_until_done(100_000, |n| {
            n.device_as::<Pc>(node)
                .is_some_and(|p| !p.stack.ping_sessions.iter().any(|s| s.id == session))
        });
        let hits = net
            .device_as_mut::<Router>(router)?
            .stack
            .filters
            .as_mut()?
            .probe
            .take()?
            .hits;
        if !done {
            return None;
        }
        let outcome = net.device_as::<Pc>(node)?.stack.last_outcome_for(to)?;
        Some((hits, outcome.sent, outcome.received))
    };
    match probe() {
        Some((hits, sent, received)) => TaskResult {
            passed: sent > 0 && hits == sent && received == 0,
            detail: format!(
                "{device} ACL {list} explicitly denied {hits}/{sent} echo requests from {from} to {to}, {received} replies"
            ),
        },
        None => TaskResult {
            passed: false,
            detail: format!(
                "Cannot verify {device} ACL {list} for {from} to {to}. Check the list, source IP and probe budget."
            ),
        },
    }
}
