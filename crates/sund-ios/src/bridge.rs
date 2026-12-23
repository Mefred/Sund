//! Switch protections shared by the interface and Port-channel command tries.
use crate::{
    Arg, CliHost, Node, ParamKind,
    Token::{Lit as L, Param as P},
    commands::with_switch,
};
use std::time::Duration;
use sund_devices::{
    stp::{Guard, RECOVER},
    switch_kernel::SwitchKernel,
};
pub const EDGE: u16 = 510;
const NO_EDGE: u16 = 511;
const BPDU: u16 = 512;
const NO_BPDU: u16 = 513;
const FILTER: u16 = 514;
const NO_FILTER: u16 = 515;
const ROOT: u16 = 516;
const LOOP: u16 = 517;
pub const NO_GUARD: u16 = 518;
pub const AUTO: u16 = 519;
const MANUAL: u16 = 520;
const INTERVAL: u16 = 521;
const RESET: u16 = 522;
const INCONSISTENT: u16 = 523;
const DISABLED: u16 = 524;
pub const SHOW: u16 = 525;
pub fn register(global: &mut Node, iface: &mut Node, user: &mut Node) {
    for (word, on, off) in [
        ("bpduguard", BPDU, NO_BPDU),
        ("bpdufilter", FILTER, NO_FILTER),
    ] {
        iface.add(
            &[L("spanning-tree"), L(word), L("enable")],
            "Enable interface BPDU policy",
            on,
        );
        iface.add(
            &[L("no"), L("spanning-tree"), L(word), L("enable")],
            "Remove interface BPDU policy",
            off,
        );
        iface.add(
            &[L("no"), L("spanning-tree"), L(word)],
            "Remove interface BPDU policy",
            off,
        );
    }
    iface.add(
        &[L("spanning-tree"), L("portfast")],
        "Forward immediately until a BPDU arrives",
        EDGE,
    );
    iface.add(
        &[L("spanning-tree"), L("portfast"), L("trunk")],
        "Enable edge forwarding on a trunk",
        EDGE,
    );
    iface.add(
        &[L("no"), L("spanning-tree"), L("portfast")],
        "Disable edge forwarding",
        NO_EDGE,
    );
    iface.add(
        &[L("spanning-tree"), L("guard"), L("root")],
        "Block superior advertisements",
        ROOT,
    );
    iface.add(
        &[L("spanning-tree"), L("guard"), L("loop")],
        "Hold silent root and alternate ports",
        LOOP,
    );
    iface.add(
        &[L("no"), L("spanning-tree"), L("guard")],
        "Remove root or loop protection",
        NO_GUARD,
    );
    global.add(
        &[L("errdisable"), L("recovery"), L("cause"), L("bpduguard")],
        "Retry BPDU-disabled ports",
        AUTO,
    );
    global.add(
        &[
            L("no"),
            L("errdisable"),
            L("recovery"),
            L("cause"),
            L("bpduguard"),
        ],
        "Require manual recovery",
        MANUAL,
    );
    global.add(
        &[
            L("errdisable"),
            L("recovery"),
            L("interval"),
            P(ParamKind::Number),
        ],
        "Recovery seconds (30-86400)",
        INTERVAL,
    );
    global.add(
        &[L("no"), L("errdisable"), L("recovery"), L("interval")],
        "Restore 300 seconds",
        RESET,
    );
    user.add(
        &[L("show"), L("spanning-tree"), L("inconsistentports")],
        "Held spanning-tree ports",
        INCONSISTENT,
    );
    user.add(
        &[L("show"), L("interfaces"), L("status"), L("err-disabled")],
        "BPDU Guard shutdowns",
        DISABLED,
    );
    user.add(
        &[L("show"), L("errdisable"), L("recovery")],
        "BPDU Guard timers",
        SHOW,
    );
}
pub fn configure(k: &mut SwitchKernel, members: Vec<u16>, h: u16) -> Result<(), String> {
    let mut policy = k.ports[members[0] as usize].policy;
    match h {
        EDGE | NO_EDGE => policy.portfast = h == EDGE,
        BPDU | NO_BPDU => policy.bpdu_guard = h == BPDU,
        FILTER | NO_FILTER => policy.filter = h == FILTER,
        ROOT => policy.guard = Guard::Root,
        LOOP => policy.guard = Guard::Loop,
        NO_GUARD => policy.guard = Guard::None,
        _ => return Err("Unknown bridge protection".into()),
    }
    if policy.filter && (policy.bpdu_guard || policy.guard != Guard::None) {
        return Err("BPDU filtering conflicts with guard protection".into());
    }
    if policy.guard == Guard::Loop && policy.portfast {
        return Err("Loop Guard cannot be used on PortFast ports".into());
    }
    for i in members {
        let p = &mut k.ports[i as usize];
        if p.policy == policy {
            continue;
        }
        let reset = p.policy.filter != policy.filter || p.policy.guard != policy.guard;
        p.policy = policy;
        if reset {
            k.tree.invalidate(i);
            k.topology_change();
        }
    }
    Ok(())
}
pub fn execute(host: &mut dyn CliHost, h: u16, args: &[Arg]) {
    let now = host.network().now().as_duration();
    let mut timers = vec![];
    let rows = with_switch(host, |s| {
        let k = &mut s.kernel;
        let mut rows = vec![];
        match h {
            AUTO | MANUAL => k.bpdu_recovery = h == AUTO,
            INTERVAL => match args.last().unwrap().as_str().parse::<u32>() {
                Ok(n @ 30..=86400) => k.recovery_interval = n,
                _ => return vec!["% Expected recovery interval 30-86400".into()],
            },
            RESET => k.recovery_interval = 300,
            INCONSISTENT => {
                for t in std::iter::once(&k.tree).chain(k.tree.instances.values()) {
                    for (&i, p) in &t.ports {
                        if let Some(reason) = p.inconsistent {
                            rows.push(format!(
                                "{} instance {} {}",
                                k.ports[i as usize].name,
                                t.vlan,
                                reason.name()
                            ))
                        }
                    }
                }
                rows.push(format!("{} inconsistent ports", rows.len()));
                return rows;
            }
            SHOW => rows.push(format!(
                "bpduguard {} interval {} seconds",
                if k.bpdu_recovery {
                    "enabled"
                } else {
                    "disabled"
                },
                k.recovery_interval
            )),
            _ => {}
        }
        for p in &k.ports {
            if h == DISABLED {
                if p.storm.as_ref().is_some_and(|s| s.disabled) {
                    rows.push(format!("{} err-disabled storm-control", p.name))
                }
                if p.security.as_ref().is_some_and(|s| s.disabled) {
                    rows.push(format!("{} err-disabled psecure-violation", p.name))
                }
            }
            if let Some(at) = p.bpdu_disabled {
                let remaining = Duration::from_secs(k.recovery_interval.into())
                    .saturating_sub(now.saturating_sub(at));
                if h == SHOW || h == DISABLED {
                    rows.push(format!(
                        "{} err-disabled bpduguard {}",
                        p.name,
                        if k.bpdu_recovery {
                            format!("retry in {}s", remaining.as_secs())
                        } else {
                            "manual recovery".into()
                        }
                    ));
                } else if k.bpdu_recovery {
                    timers.push((p.index, remaining));
                }
            }
        }
        if h == DISABLED && rows.is_empty() {
            rows.push("No BPDU Guard shutdowns".into());
        }
        rows
    })
    .unwrap_or_default();
    let node = host.node();
    for (port, delay) in timers {
        host.network().schedule_device_timer(
            node,
            delay,
            sund_sim::device::DeviceTimerId::new(RECOVER, port.into()),
        );
    }
    for line in rows {
        host.write_line(&line);
    }
}
