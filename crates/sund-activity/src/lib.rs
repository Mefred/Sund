//! Activity authoring and assessment model (phase 1: structure).
//!
//! An activity describes tasks a learner performs on a topology and
//! criteria evaluated against *actual simulated state* — never against
//! canned answers. Evaluation in this phase supports the two criteria
//! kinds the engine can honestly check: connectivity (ping results) and
//! device configuration (interface addresses).

use std::net::Ipv4Addr;

use sund_devices::Pc;
use sund_sim::Network;

/// One task of an activity.
#[derive(Clone, Debug)]
pub enum Task {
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
            Task::Connectivity {
                from,
                to,
                min_success_pct,
            } => {
                let node = net.node_by_name(from);
                match node {
                    Some(node) => {
                        net.act_on_device(node, |dev, ctx| {
                            if let Some(pc) = dev.as_any_mut().downcast_mut::<Pc>() {
                                let _ = pc.ping(ctx, *to);
                            }
                        });
                        net.run_quiescent(2_000_000);
                        let outcome = net
                            .act_on_device(node, |dev, _ctx| {
                                dev.as_any()
                                    .downcast_ref::<Pc>()
                                    .and_then(|pc| pc.stack.last_outcome_for(*to).cloned())
                            })
                            .flatten();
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
                                detail: format!("ping {from} -> {to}: no outcome (device not a PC?)"),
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
                            sund_devices::naming::resolve_port(d.ports(), interface).and_then(
                                |port| s.interface(port),
                            )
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
