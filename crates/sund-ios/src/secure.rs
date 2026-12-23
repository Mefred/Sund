//! Access-port source policy and explicit forwarding entries.
use crate::{
    Arg, Mode, Node,
    ParamKind::{Number, Word},
    Token::{Lit as L, Param as P},
};
use sund_devices::{
    PortMode, SwitchKernel,
    secure::{Address, Kind},
    switch_kernel::MacEntry,
};
use sund_packet::MacAddr;
use sund_sim::NetCtx;
pub const STICKY: u16 = 580;
const OFF: u16 = 581;
const STATIC: u16 = 582;
const PIN: u16 = 583;
const REMOVE: u16 = 584;
const UNPIN: u16 = 585;
const TIME: u16 = 586;
const TYPE: u16 = 587;
const RESET: u16 = 588;
const TABLE: u16 = 589;
const ADD: u16 = 590;
pub const DELETE: u16 = 591;
pub fn register(g: &mut Node, f: &mut Node) {
    let mac = [L("switchport"), L("port-security"), L("mac-address")];
    for (suffix, h, help) in [
        (
            vec![L("sticky")],
            STICKY,
            "Persist dynamically learned sources",
        ),
        (vec![P(Word)], STATIC, "Authorize a fixed unicast address"),
        (vec![L("sticky"), P(Word)], PIN, "Restore a sticky address"),
    ] {
        let mut path = mac.to_vec();
        path.extend(suffix);
        f.add(&path, help, h);
        path.insert(0, L("no"));
        f.add(
            &path,
            "Remove address or sticky learning",
            match h {
                STICKY => OFF,
                STATIC => REMOVE,
                _ => UNPIN,
            },
        );
    }
    f.add(
        &[
            L("switchport"),
            L("port-security"),
            L("aging"),
            L("time"),
            P(Number),
        ],
        "Dynamic secure lifetime in minutes (0 disables)",
        TIME,
    );
    f.add(
        &[
            L("no"),
            L("switchport"),
            L("port-security"),
            L("aging"),
            L("time"),
        ],
        "Disable secure aging",
        RESET,
    );
    for name in ["absolute", "inactivity"] {
        f.add(
            &[
                L("switchport"),
                L("port-security"),
                L("aging"),
                L("type"),
                L(name),
            ],
            "Select dynamic secure aging clock",
            TYPE,
        );
    }
    let mut path = vec![
        L("mac"),
        L("address-table"),
        L("static"),
        P(Word),
        L("vlan"),
        P(Number),
        L("interface"),
        P(Word),
    ];
    g.add(&path, "Pin a destination to a switched port", ADD);
    path.insert(0, L("no"));
    g.add(&path, "Remove a static destination", DELETE);
}
pub fn show(t: &mut Node) {
    t.add(
        &[L("show"), L("port-security"), L("address")],
        "List secure sources",
        TABLE,
    );
}
fn parse(s: &str) -> Result<MacAddr, String> {
    MacAddr::parse(s)
        .ok()
        .filter(|m| m.is_unicast() && m.0 != [0; 6])
        .ok_or("Expected a unicast MAC address".into())
}
pub fn execute(
    k: &mut SwitchKernel,
    ctx: &mut NetCtx,
    mode: Mode,
    h: u16,
    args: &[Arg],
) -> Result<Vec<String>, String> {
    let now = ctx.now().as_duration();
    let last = args.last().unwrap().as_str();
    if h == TABLE {
        let mut rows = vec!["Port MAC Type Age(s)".into()];
        for p in &k.ports {
            if let Some(sec) = &p.security {
                for (mac, a) in &sec.learned {
                    rows.push(format!(
                        "{} {} {:?} {}",
                        p.name,
                        crate::commands::cisco_mac(*mac),
                        a.kind,
                        now.saturating_sub(a.first).as_secs()
                    ));
                }
            }
        }
        return Ok(rows);
    }
    if h == ADD || h == DELETE {
        let mac = parse(args[args.len() - 5].as_str())?;
        let vlan = args[args.len() - 3]
            .as_str()
            .parse::<u16>()
            .map_err(|_| "Invalid VLAN")?;
        let port = k.port_by_name(last).ok_or("Invalid interface")?;
        let key = (vlan, mac);
        let existing = k.mac_table.get(&key);
        if h == DELETE {
            if !existing.is_some_and(|e| e.entry_type == "STATIC" && e.port == port) {
                return Err("No matching static entry".into());
            }
            k.mac_table.remove(&key);
        } else {
            let p = &k.ports[port as usize];
            if p.monitor
                || !k.vlans.contains_key(&vlan)
                || !p.carries(vlan)
                || p.security.is_some()
                || p.dtp.dynamic.is_some()
                || k.channels.config.contains_key(&port)
            {
                return Err("Expected an active VLAN on an unbundled switched port".into());
            }
            if existing.is_some_and(|e| e.entry_type == "SECURE") {
                return Err("Address already secured".into());
            }
            k.mac_table.insert(
                key,
                MacEntry {
                    port,
                    vlan,
                    last_seen: now,
                    entry_type: "STATIC",
                },
            );
        }
        return Ok(vec![]);
    }
    let Mode::IfConfig(i) = mode else {
        return Err("Select an access port".into());
    };
    let p = &mut k.ports[i as usize];
    let PortMode::Access(v) = p.mode else {
        return Err("Expected an access port".into());
    };
    let sec = p
        .security
        .as_mut()
        .ok_or("Enable switchport port-security first")?;
    match h {
        STICKY | OFF => {
            sec.sticky = h == STICKY;
            for a in sec.learned.values_mut() {
                if a.kind != Kind::Static {
                    a.kind = if sec.sticky {
                        Kind::Sticky
                    } else {
                        Kind::Dynamic
                    };
                }
            }
        }
        TIME | RESET => {
            sec.minutes = if h == RESET {
                0
            } else {
                last.parse::<u16>()
                    .ok()
                    .filter(|&t| t <= 1440)
                    .ok_or("Expected 0-1440 minutes")?
            }
        }
        TYPE => sec.inactivity = last == "inactivity",
        _ => {
            let mac = parse(last)?;
            let kind = if matches!(h, PIN | UNPIN) {
                Kind::Sticky
            } else {
                Kind::Static
            };
            if matches!(h, REMOVE | UNPIN) {
                if !sec.learned.get(&mac).is_some_and(|a| a.kind == kind) {
                    return Err("No matching address".into());
                }
                sec.learned.remove(&mac);
            } else {
                if k.mac_table.get(&(v, mac)).is_some_and(|e| {
                    e.entry_type == "STATIC" || e.entry_type == "SECURE" && e.port != i
                }) {
                    return Err("Address already pinned".into());
                }
                if !sec.learned.contains_key(&mac) && sec.learned.len() >= usize::from(sec.maximum)
                {
                    return Err("Secure maximum reached".into());
                }
                if kind == Kind::Sticky && !sec.sticky {
                    return Err("Enable sticky learning first".into());
                }
                sec.learned.insert(mac, Address::new(kind, now));
            }
        }
    }
    sec.pending = None;
    sec.schedule(ctx, i);
    k.sync_secure(i, now);
    Ok(vec![])
}
