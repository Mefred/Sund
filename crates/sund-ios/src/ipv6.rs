//! Shared IPv6 command handlers for wired PCs and routers.
use crate::{
    Arg, CliHost, Mode, Node,
    ParamKind::*,
    Token::{Lit as L, Param as P},
};
use std::net::Ipv6Addr as Ip;
use sund_devices::{IpStack, Pc, Router, ipv6::Prefix};
pub const ADDR: u16 = 260;
pub const REMOVE: u16 = 261;
pub const ROUTING: u16 = 262;
pub const STOP: u16 = 263;
pub const ROUTE: u16 = 264;
pub const DELETE: u16 = 265;
pub const GATEWAY: u16 = 266;
pub const BRIEF: u16 = 267;
pub const TABLE: u16 = 268;
pub const NEIGHBORS: u16 = 269;
pub const ECHO: u16 = 270;
pub const AUTO: u16 = 271;

pub fn show(n: &mut Node) {
    n.add(
        &[L("show"), L("ipv6"), L("interface"), L("brief")],
        "IPv6 interface addresses",
        BRIEF,
    );
    n.add(
        &[L("show"), L("ipv6"), L("neighbors")],
        "IPv6 neighbor cache",
        NEIGHBORS,
    );
    n.add(
        &[L("show"), L("ipv6"), L("route")],
        "Installed IPv6 routes",
        TABLE,
    );
    n.add(&[L("ping"), P(Ipv6)], "Send ICMPv6 echo requests", ECHO);
    n.add(
        &[L("ping"), L("ipv6"), P(Ipv6)],
        "Send ICMPv6 echo requests",
        ECHO,
    );
}
pub fn configure(global: &mut Node, iface: &mut Node) {
    global.add(
        &[L("ipv6"), L("unicast-routing")],
        "Enable IPv6 forwarding",
        ROUTING,
    );
    global.add(
        &[L("no"), L("ipv6"), L("unicast-routing")],
        "Disable IPv6 forwarding",
        STOP,
    );
    global.add(
        &[L("ipv6"), L("route"), P(Word), P(Ipv6)],
        "Install static IPv6 prefix via next hop",
        ROUTE,
    );
    global.add(
        &[L("no"), L("ipv6"), L("route"), P(Word), P(Ipv6)],
        "Remove static IPv6 route",
        DELETE,
    );
    iface.add(
        &[L("ipv6"), L("address"), P(Word)],
        "Address and prefix length",
        ADDR,
    );
    iface.add(
        &[L("no"), L("ipv6"), L("address")],
        "Clear IPv6 address",
        REMOVE,
    );
}
fn stack(d: &mut dyn sund_sim::device::Device) -> Option<&mut IpStack> {
    if d.as_any().is::<Pc>() {
        return Some(&mut d.as_any_mut().downcast_mut::<Pc>()?.stack);
    }
    Some(&mut d.as_any_mut().downcast_mut::<Router>()?.stack)
}
fn valid(ip: Ip) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()
}
pub fn execute(
    h: &mut dyn CliHost,
    mode: Mode,
    id: u16,
    args: &[Arg],
    apply: bool,
) -> Result<(), &'static str> {
    let node = h.node();
    let last = args.last().unwrap().as_str();
    let net = h.network();
    if id == AUTO {
        net.act_on_device(node, |d, c| {
            if let Some(pc) = d.as_any_mut().downcast_mut::<Pc>() {
                pc.stack.with_v6(|v, _| v.autoconfigure(c));
            }
        });
        if !apply {
            if !net.run_bounded(std::time::Duration::from_secs(10), 10000) {
                return Err("SLAAC event budget exceeded");
            }
            if let Some(status) = net
                .device_as::<Pc>(node)
                .and_then(|pc| pc.stack.v6.as_ref()?.dad_status())
            {
                h.write_line(&status);
                return Ok(());
            }
            let address = net
                .device_as::<Pc>(node)
                .and_then(|pc| pc.stack.v6.as_ref()?.addresses.get(&0))
                .copied();
            h.write_line(&address.map_or_else(
                || "SLAAC pending: no router advertisement received".into(),
                |a| format!("SLAAC assigned {a}"),
            ));
        }
        return Ok(());
    }
    if id == ECHO {
        let ip = last.parse().map_err(|_| "Expected IPv6 destination")?;
        let count = if mode == Mode::PcConsole { 4 } else { 5 };
        let received = sund_devices::ipv6::ping(net, node, ip, count)?;
        h.write_line(&format!(
            "ICMPv6 {ip} Sent = {count}, Received = {received}, Lost = {}",
            count - received
        ));
        return Ok(());
    }
    let rows = net
        .act_on_device(node, |d, c| {
            let s = stack(d).ok_or("IPv6 unavailable")?;
            s.with_v6(|v, s| -> Result<Vec<String>, &'static str> {
                let mut lines = vec![];
                match id {
                    ADDR | REMOVE => {
                        let i = match mode {
                            Mode::IfConfig(i) => i,
                            Mode::PcConsole => 0,
                            _ => return Err("Select an interface"),
                        };
                        if s.dot1q.get(&i).is_some_and(|sub| sub.vlan.is_none()) {
                            return Err("Configure dot1Q first");
                        }
                        if id == REMOVE {
                            v.set(i, None)
                        } else {
                            let p = Prefix::parse(last)
                                .filter(|p| valid(p.0))
                                .ok_or("Expected unicast IPv6 address/prefix")?;
                            if v.addresses
                                .iter()
                                .any(|(&j, a)| i != j && (a.contains(p.0) || p.contains(a.0)))
                            {
                                return Err("Overlapping IPv6 prefix");
                            }
                            if v.auto {
                                v.auto = false;
                                v.routes.clear();
                            }
                            v.set(i, Some(p));
                        }
                    }
                    ROUTING | STOP => v.routing = id == ROUTING,
                    ROUTE | DELETE | GATEWAY => {
                        if id == GATEWAY && v.auto {
                            return Err("Configure a manual address before overriding SLAAC");
                        };
                        let dst = if id == GATEWAY {
                            Prefix(Ip::UNSPECIFIED, 0)
                        } else {
                            Prefix::parse(args[args.len() - 2].as_str())
                                .filter(|p| p.network() == *p)
                                .ok_or("Invalid IPv6 network prefix")?
                        };
                        let via = last
                            .parse::<Ip>()
                            .ok()
                            .filter(|a| valid(*a) && !a.is_unicast_link_local())
                            .ok_or("Expected global unicast next hop")?;
                        if id == DELETE {
                            if v.routes.get(&dst) != Some(&via) {
                                return Err("Route not configured");
                            }
                            v.routes.remove(&dst);
                        } else {
                            v.routes.insert(dst, via);
                        }
                    }
                    TABLE | BRIEF => {
                        if id == BRIEF
                            && let Some(status) = v.dad_status()
                        {
                            lines.push(status);
                        }
                        if id == TABLE {
                            lines.push(format!(
                                "IPv6 forwarding {}",
                                if v.routing { "enabled" } else { "disabled" }
                            ));
                        }
                        for (&i, &a) in &v.addresses {
                            let name = &s.interface(i).unwrap().name;
                            if id == BRIEF {
                                lines.push(format!(
                                    "{name} {} {a}",
                                    if s.operational(i) { "up" } else { "down" }
                                ));
                            } else if s.operational(i) {
                                lines.push(format!("C {} via {name}", a.network()));
                            }
                        }
                        if id == TABLE {
                            for (p, &gw) in &v.routes {
                                if v.connected(s, gw).is_some() {
                                    lines.push(format!("S {p} via {gw}"));
                                }
                            }
                        }
                    }
                    NEIGHBORS => {
                        for (&(i, ip), &(mac, until)) in &v.neighbors {
                            if until > c.now().as_duration() {
                                lines.push(format!(
                                    "{ip} {} {}",
                                    mac.to_cisco_string(),
                                    s.interface(i).unwrap().name
                                ));
                            }
                        }
                    }
                    _ => return Err("Unknown IPv6 operation"),
                }
                if lines.is_empty() && id >= BRIEF {
                    lines.push("No IPv6 entries".into());
                }
                Ok(lines)
            })
        })
        .ok_or("Missing node")??;
    for row in rows {
        h.write_line(&row);
    }
    Ok(())
}
