//! One local physical SPAN session. No remote transport or VLAN sources.
use crate::{
    Arg, Node,
    ParamKind::{Number, Word},
    Token::{Lit as L, Param as P},
};
use sund_devices::SwitchKernel;
pub const SOURCE: u16 = 630;
const DEST: u16 = 631;
const REMOVE: u16 = 632;
pub const SHOW: u16 = 633;
pub const SNOOP: u16 = 634;
pub const GROUPS: u16 = 635;
pub const QUERIER: u16 = 636;
pub fn register(g: &mut Node) {
    for (ip, p) in [("ip", "igmp"), ("ipv6", "mld")] {
        g.add(
            &[
                L(ip),
                L(p),
                L("snooping"),
                L("querier"),
                L("address"),
                P(Word),
            ],
            "Send general queries from this address",
            QUERIER,
        );
        g.add(
            &[L("no"), L(ip), L(p), L("snooping"), L("querier")],
            "Stop general queries",
            QUERIER,
        );
        g.add(
            &[L(ip), L(p), L("snooping")],
            "Learn multicast listeners",
            SNOOP,
        );
        g.add(
            &[L("no"), L(ip), L(p), L("snooping")],
            "Disable listener learning",
            SNOOP,
        );
    }
    let mut path = vec![
        L("monitor"),
        L("session"),
        P(Number),
        L("source"),
        L("interface"),
        P(Word),
    ];
    g.add(&path, "Mirror both directions", SOURCE);
    for name in ["rx", "tx", "both"] {
        path.push(L(name));
        g.add(&path, "Mirror selected direction", SOURCE);
        path.pop();
    }
    path[3] = L("destination");
    g.add(&path, "Reserve an analyzer port", DEST);
    g.add(
        &[L("no"), L("monitor"), L("session"), P(Number)],
        "Release the monitor port",
        REMOVE,
    );
}
pub fn show(t: &mut Node) {
    for (ip, p) in [("ip", "igmp"), ("ipv6", "mld")] {
        t.add(
            &[L("show"), L(ip), L(p), L("snooping"), L("groups")],
            "Live multicast listeners",
            GROUPS,
        );
    }
    t.add(
        &[L("show"), L("monitor"), L("session"), P(Number)],
        "Local SPAN configuration",
        SHOW,
    );
}
pub fn execute(k: &mut SwitchKernel, h: u16, args: &[Arg]) -> Result<Vec<String>, String> {
    let id = args[if h == REMOVE || h == SHOW { 3 } else { 2 }].as_str();
    if id != "1" {
        return Err("Only local monitor session 1 is supported".into());
    }
    let mut span = k.span;
    match h {
        SHOW => {
            let name = |i: Option<u16>| {
                i.map(|j| k.ports[j as usize].name.as_str())
                    .unwrap_or("unset")
            };
            return Ok(vec![format!(
                "Session 1 source {} {} destination {} {}",
                name(span.source),
                span.direction(),
                name(span.dest),
                if span.active(&k.ports) {
                    "active"
                } else {
                    "inactive"
                }
            )]);
        }
        REMOVE => span = Default::default(),
        SOURCE => {
            span.source = Some(k.port_by_name(args[5].as_str()).ok_or("Unknown source")?);
            let direction = args.get(6).map(|a| a.as_str()).unwrap_or("both");
            span.rx = direction != "tx";
            span.tx = direction != "rx";
        }
        _ => {
            let i = k
                .port_by_name(args[5].as_str())
                .ok_or("Unknown destination")?;
            let p = &k.ports[i as usize];
            if p.routed
                || p.security.is_some()
                || p.storm.is_some()
                || p.bpdu_disabled.is_some()
                || k.channels.config.contains_key(&i)
                || k.mac_table
                    .values()
                    .any(|e| e.port == i && e.entry_type == "STATIC")
            {
                return Err("Destination must be a standalone switched port without security or static MAC entries".into());
            }
            span.dest = Some(i);
        }
    }
    if span.source.is_some() && span.source == span.dest {
        return Err("Source and destination must differ".into());
    }
    if span.dest != k.span.dest {
        for j in [k.span.dest, span.dest].into_iter().flatten() {
            k.ports[j as usize].monitor = span.dest == Some(j);
            k.ports[j as usize].reset_dtp();
            k.snooping.forget(j);
            k.tree.invalidate(j);
        }
        k.topology_change();
    }
    k.span = span;
    Ok(vec![])
}
