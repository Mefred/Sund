//! Router NAT configuration, inspection and dynamic translation management.
use crate::{
    Arg, CliHost, Mode, Node,
    ParamKind::{Interface, Ipv4, Number},
    Token::{Lit as L, Param as P},
    commands::with_router,
};
use std::net::Ipv4Addr as Ip;
use sund_devices::nat::Role;
use sund_packet::ipv4::Ipv4Protocol;

pub const INSIDE: u16 = 300;
const OUTSIDE: u16 = 301;
const NO_INSIDE: u16 = 302;
const NO_OUTSIDE: u16 = 303;
const STATIC: u16 = 304;
const REMOVE: u16 = 305;
const OVERLOAD: u16 = 306;
const DISABLE: u16 = 307;
const TABLE: u16 = 308;
const STATS: u16 = 309;
pub const CLEAR: u16 = 310;
pub fn register(global: &mut Node, iface: &mut Node, privileged: &mut Node) {
    for (word, add, remove) in [
        ("inside", INSIDE, NO_INSIDE),
        ("outside", OUTSIDE, NO_OUTSIDE),
    ] {
        iface.add(&[L("ip"), L("nat"), L(word)], "Set NAT interface role", add);
        iface.add(
            &[L("no"), L("ip"), L("nat"), L(word)],
            "Remove NAT interface role",
            remove,
        );
    }
    for (remove, static_id, pat_id) in [(false, STATIC, OVERLOAD), (true, REMOVE, DISABLE)] {
        let mut path = vec![L("ip"), L("nat"), L("inside"), L("source")];
        if remove {
            path.insert(0, L("no"));
        }
        let mut direct = path.clone();
        direct.extend([L("static"), P(Ipv4), P(Ipv4)]);
        global.add(
            &direct,
            "Static inside local and global IPv4 addresses",
            static_id,
        );
        path.extend([
            L("list"),
            P(Number),
            L("interface"),
            P(Interface),
            L("overload"),
        ]);
        global.add(
            &path,
            "Overload matching sources on an outside interface",
            pat_id,
        );
    }
    privileged.add(
        &[L("show"), L("ip"), L("nat"), L("translations")],
        "Static and active translations",
        TABLE,
    );
    privileged.add(
        &[L("show"), L("ip"), L("nat"), L("statistics")],
        "NAT roles, activity and expiry",
        STATS,
    );
    privileged.add(
        &[L("clear"), L("ip"), L("nat"), L("translation"), L("*")],
        "Clear dynamic translations",
        CLEAR,
    );
}
pub fn execute(
    host: &mut dyn CliHost,
    mode: Mode,
    h: u16,
    args: &[Arg],
) -> Result<(), &'static str> {
    let now = host.network().now().as_duration();
    let rows = with_router(host, |router| -> Result<Vec<String>, &'static str> {
        let s = &mut router.stack;
        let mut rows = vec![];
        match h {
            INSIDE..=NO_OUTSIDE => {
                let Mode::IfConfig(i) = mode else {
                    return Err("Select a routed interface");
                };
                let role = if matches!(h, INSIDE | NO_INSIDE) {
                    Role::Inside
                } else {
                    Role::Outside
                };
                let n = s.nat.get_or_insert_with(Default::default);
                if matches!(h, NO_INSIDE | NO_OUTSIDE) {
                    if n.roles.get(&i) != Some(&role) {
                        return Err("Interface does not have this NAT role");
                    }
                    n.roles.remove(&i);
                } else if n.roles.insert(i, role) == Some(role) {
                    return Ok(rows);
                }
                n.clear();
            }
            STATIC | REMOVE => {
                let read = |i: usize| {
                    args[i]
                        .as_str()
                        .parse::<Ip>()
                        .map_err(|_| "Invalid IPv4 address")
                };
                let local = read(args.len() - 2)?;
                let global = read(args.len() - 1)?;
                if h == STATIC
                    && (local == global
                        || [local, global].iter().any(|ip| {
                            ip.is_multicast()
                                || ip.is_loopback()
                                || ip.is_broadcast()
                                || ip.is_unspecified()
                                || s.interface_with_ip(*ip).is_some()
                        }))
                {
                    return Err("Expected distinct unicast addresses not owned by this router");
                }
                s.nat.get_or_insert_with(Default::default).set_static(
                    local,
                    global,
                    h == REMOVE,
                )?;
            }
            OVERLOAD | DISABLE => {
                let id = args[args.len() - 4]
                    .as_str()
                    .parse::<u16>()
                    .map_err(|_| "Invalid ACL number")?;
                sund_devices::acl::extended(id)?;
                let i = s
                    .logical_port(args[args.len() - 2].as_str())
                    .ok_or("Unknown interface")?;
                let n = s.nat.get_or_insert_with(Default::default);
                if h == DISABLE {
                    if n.overload != Some((id, i)) {
                        return Err("No matching overload rule");
                    }
                    n.overload = None;
                } else {
                    if let Some(existing) = n.overload {
                        if existing == (id, i) {
                            return Ok(rows);
                        }
                        return Err("Remove the current overload rule first");
                    }
                    n.overload = Some((id, i));
                }
                n.clear();
            }
            CLEAR => {
                if let Some(n) = &mut s.nat {
                    n.clear();
                }
            }
            STATS | TABLE => {
                let Some(n) = &mut s.nat else {
                    return Ok(vec!["NAT is not configured".into()]);
                };
                n.expire(now);
                if h == TABLE {
                    rows.push(
                        "Pro Inside global          Inside local           Outside global".into(),
                    );
                    for (local, global) in &n.statics {
                        rows.push(format!("--- {global:<22} {local:<22} ---"));
                    }
                    for (key, b) in n.entries(now) {
                        let f = b.flow;
                        let proto = Ipv4Protocol::from_u8(f.protocol);
                        rows.push(format!(
                            "{proto} {}:{key} {}:{} {}:{} ({}s)",
                            b.global,
                            f.local,
                            f.port,
                            f.peer,
                            f.remote,
                            (b.expires - now).as_secs()
                        ));
                    }
                } else {
                    let dynamic = n.entries(now).count();
                    rows.push(format!(
                        "Total active translations: {} ({} static, {dynamic} dynamic)",
                        n.statics.len() + dynamic,
                        n.statics.len()
                    ));
                    for (&i, role) in &n.roles {
                        if let Some(iface) = &s.interfaces[i as usize] {
                            rows.push(format!("{} interface {}", role.name(), iface.name));
                        }
                    }
                    if let Some((list, i)) = n.overload {
                        let iface = s.interfaces[i as usize]
                            .as_ref()
                            .ok_or("Overload interface unavailable")?;
                        let status = if n.roles.get(&i) != Some(&Role::Outside) {
                            "missing outside role"
                        } else if !iface.is_usable() {
                            "interface unavailable"
                        } else if !s
                            .filters
                            .as_ref()
                            .is_some_and(|f| f.lists.contains_key(&list))
                        {
                            "missing ACL"
                        } else {
                            "configured"
                        };
                        rows.push(format!(
                            "Overload list {list} interface {} ({status})",
                            iface.name
                        ));
                    }
                    rows.push(format!(
                        "Translated packets: {}  Expired translations: {}",
                        n.hits, n.expired
                    ));
                }
            }
            _ => unreachable!(),
        }
        Ok(rows)
    })
    .ok_or("NAT requires a router")??;
    for row in rows {
        host.write_line(&row);
    }
    Ok(())
}
