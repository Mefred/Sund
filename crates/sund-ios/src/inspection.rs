//! Switch ingress validation, including negation and live verification.
use crate::{
    Arg, Mode, Node,
    ParamKind::Number,
    Token::{Lit as L, Param as P},
};
use sund_devices::SwitchKernel;
pub const OPTION: u16 = 600;
const DAI: u16 = 601;
const TRUST: u16 = 602;
const VERIFY: u16 = 603;
const RA: u16 = 604;
const LIMIT: u16 = 605;
const STORM: u16 = 606;
const ACTION: u16 = 607;
pub const SHOW: u16 = 608;
use sund_devices::inspection::Storm;

pub fn register(g: &mut Node, f: &mut Node) {
    for name in Storm::CLASSES {
        f.add(
            &[L("storm-control"), L(name), L("level"), L("pps"), P(Number)],
            "Ingress packet threshold per virtual second",
            STORM,
        );
        f.add(
            &[L("no"), L("storm-control"), L(name), L("level")],
            "Disable ingress threshold",
            STORM,
        );
    }
    f.add(
        &[L("storm-control"), L("action"), L("shutdown")],
        "Disable port when threshold exceeded",
        ACTION,
    );
    f.add(
        &[L("no"), L("storm-control"), L("action"), L("shutdown")],
        "Drop excess frames only",
        ACTION,
    );
    for (mut path, h, help) in [
        (
            vec![
                L("ip"),
                L("dhcp"),
                L("snooping"),
                L("information"),
                L("option"),
            ],
            OPTION,
            "Insert Option 82 on client messages",
        ),
        (
            vec![L("ip"), L("arp"), L("inspection"), L("vlan"), P(Number)],
            DAI,
            "Check ARP against DHCP snooping bindings",
        ),
        (
            vec![L("ip"), L("arp"), L("inspection"), L("trust")],
            TRUST,
            "Trust ARP on this interface",
        ),
        (
            vec![L("ip"), L("verify"), L("source")],
            VERIFY,
            "Require bound IPv4 source",
        ),
        (
            vec![L("ipv6"), L("nd"), L("raguard")],
            RA,
            "Block ingress router advertisements",
        ),
        (
            vec![
                L("ip"),
                L("dhcp"),
                L("snooping"),
                L("limit"),
                L("rate"),
                P(Number),
            ],
            LIMIT,
            "Limit DHCP packets per second",
        ),
    ] {
        let table = if matches!(h, OPTION | DAI) {
            &mut *g
        } else {
            &mut *f
        };
        table.add(&path, help, h);
        if h == LIMIT {
            path.pop();
        }
        path.insert(0, L("no"));
        table.add(&path, "Remove ingress policy", h);
    }
}
pub fn show(t: &mut Node) {
    for path in [
        vec![L("show"), L("storm-control")],
        vec![L("show"), L("ip"), L("arp"), L("inspection")],
        vec![L("show"), L("ip"), L("verify"), L("source")],
        vec![L("show"), L("ipv6"), L("nd"), L("raguard")],
    ] {
        t.add(&path, "Ingress policies and counters", SHOW);
    }
}
pub fn execute(
    k: &mut SwitchKernel,
    mode: Mode,
    h: u16,
    args: &[Arg],
) -> Result<Vec<String>, String> {
    let g = &mut k.snooping.guard;
    let on = args[0].as_str() != "no";
    let number = || {
        args.last()
            .unwrap()
            .as_str()
            .parse::<u16>()
            .ok()
            .filter(|n| *n > 0)
    };
    let mut rows = vec![];
    match h {
        SHOW => {
            rows.push(format!(
                "ARP inspection VLANs {:?}, Option 82 {}",
                g.dai,
                if g.option82 { "enabled" } else { "disabled" }
            ));
            for p in &k.ports {
                if let Some(storm) = &p.storm {
                    for (idx, name) in Storm::CLASSES.iter().enumerate() {
                        if storm.limit[idx] != 0 {
                            rows.push(format!(
                                "{} {name} {} pps {} drops {} {}",
                                p.name,
                                storm.limit[idx],
                                if storm.shutdown { "shutdown" } else { "filter" },
                                storm.dropped[idx],
                                if storm.disabled { "err-disabled" } else { "" }
                            ));
                        }
                    }
                }
                for line in g.port_config(p.index) {
                    rows.push(format!("{}{line}", p.name));
                }
            }
            for (k, v) in &g.counters {
                rows.push(format!("{k}: {v}"));
            }
        }
        OPTION => g.option82 = on,
        DAI => {
            let v = number()
                .filter(|v| *v <= 4094)
                .ok_or("Expected VLAN 1-4094")?;
            if on {
                g.dai.insert(v);
            } else {
                g.dai.remove(&v);
            }
        }
        _ => {
            let Mode::IfConfig(i) = mode else {
                return Err("Select a switched port".into());
            };
            if h == STORM || h == ACTION {
                let port = &mut k.ports[i as usize];
                if h == STORM {
                    let n = if on {
                        args.last()
                            .unwrap()
                            .as_str()
                            .parse::<u32>()
                            .ok()
                            .filter(|&n| n != 0)
                            .ok_or("Expected a positive packet rate")?
                    } else {
                        0
                    };
                    let class = Storm::CLASSES
                        .iter()
                        .position(|&name| name == args[if on { 1 } else { 2 }].as_str())
                        .ok_or("Unknown traffic class")?;
                    port.storm.get_or_insert_default().limit[class] = n;
                } else {
                    port.storm.get_or_insert_default().shutdown = on;
                }
                if port
                    .storm
                    .as_ref()
                    .is_some_and(|s| s.limit == [0; 3] && !s.shutdown && !s.disabled)
                {
                    port.storm = None;
                }
            } else if h == LIMIT {
                if on {
                    g.rate.insert(i, number().ok_or("Expected rate 1-65535")?);
                } else {
                    g.rate.remove(&i);
                }
                g.forget(i);
            } else {
                let set = match h {
                    RA => &mut g.ra,
                    VERIFY => &mut g.source,
                    _ => &mut g.arp_trust,
                };
                if on {
                    set.insert(i);
                } else {
                    set.remove(&i);
                }
            }
        }
    }
    Ok(rows)
}
