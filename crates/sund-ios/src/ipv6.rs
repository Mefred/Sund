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
pub const DHCP: u16 = 272;
pub const POOL: u16 = 273;
const PREFIX: u16 = 274;
const SERVER: u16 = 275;
const DETACH: u16 = 276;
const REMOVE_POOL: u16 = 277;
pub const BINDINGS: u16 = 278;
pub const CLIENT: u16 = 279;
pub fn pool_table() -> Node {
    let mut n = Node::default();
    n.add(
        &[L("address"), L("prefix"), P(Word)],
        "Set the on-link /64 for address leases",
        PREFIX,
    );
    n.add(&[L("end")], "Privileged EXEC", crate::handlers::END);
    n.add(&[L("exit")], "Global configuration", crate::handlers::EXIT);
    n
}

pub const TRACE: u16 = 336;
pub const SIZED: u16 = 337;
pub fn show(n: &mut Node, pc: bool) {
    n.add(
        &[L(if pc { "tracert" } else { "traceroute" }), P(Ipv6)],
        "Trace IPv6 hops",
        TRACE,
    );
    n.add(
        &[L("ping"), P(Ipv6), L("size"), P(Number)],
        "IPv6 probe size 52-65535",
        SIZED,
    );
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
        &[L("ipv6"), L("dhcp"), L("pool"), P(Word)],
        "Configure a DHCPv6 pool",
        POOL,
    );
    global.add(
        &[L("no"), L("ipv6"), L("dhcp"), L("pool"), P(Word)],
        "Remove the DHCPv6 pool and bindings",
        REMOVE_POOL,
    );
    iface.add(
        &[L("ipv6"), L("dhcp"), L("server"), P(Word)],
        "Serve a local DHCPv6 pool",
        SERVER,
    );
    iface.add(
        &[L("no"), L("ipv6"), L("dhcp"), L("server"), P(Word)],
        "Stop serving this pool",
        DETACH,
    );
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
    global.add(
        &[L("ipv6"), L("route"), P(Word), P(Interface), P(Ipv6)],
        "Static route via scoped link-local next hop",
        ROUTE,
    );
    global.add(
        &[
            L("no"),
            L("ipv6"),
            L("route"),
            P(Word),
            P(Interface),
            P(Ipv6),
        ],
        "Remove scoped static route",
        DELETE,
    );
    interface(iface);
}
pub const LIFE: u16 = 330;
const SUPPRESS: u16 = 331;
const RESUME: u16 = 332;
const RESET: u16 = 333;
const MTU: u16 = 334;
pub const RESET_MTU: u16 = 335;
const INTERVAL: u16 = 338;
pub const NO_INTERVAL: u16 = 339;
const PREFIX_TIME: u16 = 340;
pub const RESET_PREFIX: u16 = 341;
pub fn interface(iface: &mut Node) {
    iface.add(
        &[
            L("ipv6"),
            L("nd"),
            L("prefix"),
            P(Word),
            P(Number),
            P(Number),
        ],
        "Advertised /64 valid and preferred lifetimes",
        PREFIX_TIME,
    );
    iface.add(
        &[L("no"), L("ipv6"), L("nd"), L("prefix"), P(Word)],
        "Use default prefix lifetimes",
        RESET_PREFIX,
    );
    iface.add(
        &[L("ipv6"), L("nd"), L("ra"), L("interval"), P(Number)],
        "Send periodic advertisements every 4-1800 seconds",
        INTERVAL,
    );
    iface.add(
        &[L("no"), L("ipv6"), L("nd"), L("ra"), L("interval")],
        "Stop periodic advertisements",
        NO_INTERVAL,
    );
    iface.add(
        &[L("ipv6"), L("nd"), L("ra"), L("lifetime"), P(Number)],
        "Default router lifetime in seconds",
        LIFE,
    );
    iface.add(
        &[L("no"), L("ipv6"), L("nd"), L("ra"), L("lifetime")],
        "Restore router lifetime",
        RESET,
    );
    iface.add(
        &[L("ipv6"), L("nd"), L("ra"), L("suppress"), L("all")],
        "Suppress router advertisements",
        SUPPRESS,
    );
    iface.add(
        &[
            L("no"),
            L("ipv6"),
            L("nd"),
            L("ra"),
            L("suppress"),
            L("all"),
        ],
        "Enable router advertisements",
        RESUME,
    );
    iface.add(
        &[L("ipv6"), L("mtu"), P(Number)],
        "IPv6 MTU 1280-4294967295",
        MTU,
    );
    iface.add(&[L("no"), L("ipv6"), L("mtu")], "Reset IPv6 MTU", RESET_MTU);
    iface.add(
        &[L("no"), L("ipv6"), L("address"), P(Word)],
        "Remove one address",
        REMOVE,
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
    if d.as_any().is::<sund_devices::Switch>() {
        return Some(
            &mut d
                .as_any_mut()
                .downcast_mut::<sund_devices::Switch>()?
                .kernel
                .svis
                .as_mut()?
                .stack,
        );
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
    if matches!(id, AUTO | DHCP) {
        let service = if id == AUTO { "SLAAC" } else { "DHCPv6" };
        net.act_on_device(node, |d, c| {
            if let Some(pc) = d.as_any_mut().downcast_mut::<Pc>() {
                pc.stack.with_v6(|v, s| {
                    v.check_address(s, c, 0, None);
                    if id == AUTO {
                        v.autoconfigure(c)
                    } else {
                        v.dhcp_start(c)
                    }
                });
            }
        });
        if !apply {
            if !net.run_bounded(std::time::Duration::from_secs(10), 10000) {
                return Err("IPv6 configuration event budget exceeded");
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
                || {
                    if id == AUTO {
                        "SLAAC pending: no router advertisement received".into()
                    } else {
                        "DHCPv6 pending: no lease received".into()
                    }
                },
                |a| format!("{service} assigned {a}"),
            ));
        }
        return Ok(());
    }
    if matches!(id, TRACE | SIZED) {
        let ip = args
            .iter()
            .find_map(|a| a.get(Ipv6))
            .and_then(|v| v.parse().ok())
            .ok_or("Expected IPv6 destination")?;
        let size = if id == SIZED {
            last.parse().map_err(|_| "Invalid size")?
        } else {
            52
        };
        let mut lines = vec![];
        for hop in 1..=30 {
            let ttl = if id == TRACE { hop } else { 64 };
            let r = sund_devices::ipv6::probe(net, node, ip, ttl, size)?;
            lines.push(match r {
                None => format!("{ttl} *"),
                Some(r) => format!(
                    "{ttl} {} {}",
                    r.from,
                    match r.kind {
                        129 => "Echo reply".into(),
                        3 => "Time exceeded".into(),
                        2 => format!("Packet too big MTU {}", r.info),
                        4 => format!("Parameter problem pointer {}", r.info),
                        _ => format!("Unreachable code {}", r.code),
                    }
                ),
            });
            if id == SIZED || r.is_some_and(|r| r.kind != 3) {
                break;
            }
        }
        for line in lines {
            h.write_line(&line)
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
            if let Some(sw) = d.as_any_mut().downcast_mut::<sund_devices::Switch>() {
                sw.kernel.sync_svis(c)
            }
            let s = stack(d).ok_or("IPv6 unavailable")?;
            s.with_v6(|v, s| -> Result<Vec<String>, &'static str> {
                let mut lines = vec![];
                match id {
                    POOL => {
                        if v.pool.as_ref().is_some_and(|p| p.name != last) {
                            return Err("Only one DHCPv6 pool is supported");
                        }
                        v.pool.get_or_insert_with(Default::default).name = last.into();
                    }
                    REMOVE_POOL => {
                        if !v.pool.as_ref().is_some_and(|p| p.name == last) {
                            return Err("No such DHCPv6 pool");
                        }
                        v.pool = None;
                    }
                    PREFIX => {
                        let prefix = Prefix::parse(last)
                            .filter(|a| {
                                a.1 == 64
                                    && a.network() == *a
                                    && valid(a.0)
                                    && !a.0.is_unicast_link_local()
                            })
                            .ok_or("Expected an IPv6 network address with /64")?;
                        v.pool
                            .as_mut()
                            .ok_or("Create a DHCPv6 pool first")?
                            .configure(prefix);
                    }
                    SERVER | DETACH => {
                        let Mode::IfConfig(i) = mode else {
                            return Err("Select a routed interface");
                        };
                        let pool = v
                            .pool
                            .as_mut()
                            .filter(|p| p.name == last)
                            .ok_or("No such DHCPv6 pool")?;
                        if id == DETACH {
                            if pool.interface != Some(i) {
                                return Err("Pool is not attached here");
                            }
                            pool.interface = None;
                        } else {
                            if pool.interface.is_some_and(|j| j != i) {
                                return Err("Pool already attached to another interface");
                            }
                            pool.interface = Some(i);
                        }
                    }
                    BINDINGS if last == "pool" => {
                        let Some(pool) = &v.pool else {
                            return Ok(vec!["No DHCPv6 pool configured".into()]);
                        };
                        let iface = pool.interface.and_then(|i| s.interface(i));
                        let state = match (pool.network, pool.interface) {
                            (None, _) => "missing address prefix",
                            (_, None) => "detached",
                            (_, Some(i)) if !s.operational(i) => "interface down",
                            (Some(prefix), Some(i))
                                if v.addresses.get(&i).map(|a| a.network()) != Some(prefix) =>
                            {
                                "interface prefix mismatch"
                            }
                            _ => "serving",
                        };
                        lines.push(format!(
                            "Pool {} prefix {} on {} · {state} · {} active leases",
                            pool.name,
                            pool.network
                                .map_or_else(|| "unset".into(), |p| p.to_string()),
                            iface.map_or("none", |p| p.name.as_str()),
                            pool.bindings(c.now().as_duration()).count()
                        ));
                    }
                    BINDINGS => {
                        if let Some(pool) = &v.pool {
                            let now = c.now().as_duration();
                            lines.push(format!(
                                "Pool {}  Client MAC  Address  Remaining",
                                pool.name
                            ));
                            for (mac, address, left) in pool.bindings(now) {
                                lines.push(format!(
                                    "{} {address} {}s",
                                    mac.to_cisco_string(),
                                    left.as_secs()
                                ));
                            }
                        }
                    }
                    CLIENT => {
                        if let Some(cl) = &v.client {
                            if let Some(status) = v.dad_status() {
                                lines.push(status);
                            } else if let Some((ip, server, until)) = cl.binding {
                                lines.push(format!(
                                    "DHCPv6 {ip} server {} remaining {}s",
                                    server.to_cisco_string(),
                                    until.saturating_sub(c.now().as_duration()).as_secs()
                                ));
                            } else {
                                lines.push("DHCPv6 pending".into());
                            }
                        }
                    }
                    LIFE..=RESET_MTU | INTERVAL..=RESET_PREFIX => {
                        let Mode::IfConfig(i) = mode else {
                            return Err("Select an interface");
                        };
                        match id {
                            INTERVAL => v.set_interval(
                                c,
                                i,
                                Some(last.parse().map_err(|_| "Invalid RA interval")?),
                            )?,
                            NO_INTERVAL => v.set_interval(c, i, None)?,
                            PREFIX_TIME | RESET_PREFIX => {
                                let net = Prefix::parse(if id == PREFIX_TIME {
                                    args[3].as_str()
                                } else {
                                    last
                                })
                                .filter(|a| a.1 == 64 && a.network() == *a)
                                .ok_or("Expected /64 network")?;
                                if id == RESET_PREFIX {
                                    v.prefix_lifetimes.remove(&(i, net));
                                } else {
                                    if !v.all().any(|(j, a)| j == i && a.network() == net) {
                                        return Err(
                                            "Configure a matching IPv6 interface prefix first",
                                        );
                                    }
                                    let valid = args[4]
                                        .as_str()
                                        .parse::<u32>()
                                        .map_err(|_| "Invalid valid lifetime")?;
                                    let preferred = last
                                        .parse::<u32>()
                                        .ok()
                                        .filter(|t| *t <= valid)
                                        .ok_or("Preferred lifetime exceeds valid lifetime")?;
                                    v.prefix_lifetimes.insert((i, net), (valid, preferred));
                                }
                            }
                            LIFE => {
                                v.lifetime.insert(
                                    i,
                                    last.parse::<u16>()
                                        .ok()
                                        .filter(|n| *n <= 9000)
                                        .ok_or("Expected lifetime 0-9000")?,
                                );
                            }
                            RESET => {
                                v.lifetime.remove(&i);
                            }
                            SUPPRESS => {
                                v.suppress.insert(i);
                            }
                            RESUME => {
                                v.suppress.remove(&i);
                            }
                            MTU => {
                                v.mtu.insert(
                                    i,
                                    last.parse::<usize>()
                                        .ok()
                                        .filter(|n| (1280..=u32::MAX as usize).contains(n))
                                        .ok_or("Expected MTU 1280-4294967295")?,
                                );
                            }
                            _ => {
                                v.mtu.remove(&i);
                            }
                        }
                    }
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
                            if args.iter().any(|a| a.get(Word).is_some()) {
                                v.remove(i, Prefix::parse(last).ok_or("Invalid prefix")?)?
                            } else {
                                v.set(i, None)
                            }
                        } else {
                            let p = Prefix::parse(last)
                                .filter(|p| valid(p.0))
                                .ok_or("Expected unicast IPv6 address/prefix")?;
                            if v.all()
                                .any(|(j, a)| i != j && (a.contains(p.0) || p.contains(a.0)))
                            {
                                return Err("Overlapping IPv6 prefix");
                            }
                            if v.auto {
                                v.client = None;
                                v.auto = false;
                                v.routes.clear();
                            }
                            if mode == Mode::PcConsole {
                                v.set(i, Some(p));
                            } else {
                                v.add(i, p)
                            }
                            v.check_address(s, c, i, Some(p.0));
                        }
                    }
                    ROUTING | STOP => v.routing = id == ROUTING,
                    ROUTE | DELETE | GATEWAY => {
                        if id == GATEWAY && v.auto {
                            return Err("Configure a manual address before overriding SLAAC");
                        };
                        let scope = args
                            .iter()
                            .find_map(|a| a.get(Interface))
                            .map(|name| s.logical_port(name).ok_or("Unknown routed interface"))
                            .transpose()?;
                        let dst = if id == GATEWAY {
                            Prefix(Ip::UNSPECIFIED, 0)
                        } else {
                            Prefix::parse(
                                args[args.len() - 2 - usize::from(scope.is_some())].as_str(),
                            )
                            .filter(|p| p.network() == *p)
                            .ok_or("Invalid IPv6 network prefix")?
                        };
                        let via = last
                            .parse::<Ip>()
                            .ok()
                            .filter(|a| {
                                valid(*a)
                                    && (id == GATEWAY
                                        || scope.is_some() == a.is_unicast_link_local())
                            })
                            .ok_or("Link-local next hops require a routed interface")?;
                        if id == DELETE {
                            if v.routes.get(&dst) != Some(&via)
                                || v.scopes.get(&dst).copied() != scope
                            {
                                return Err("Route not configured");
                            }
                            v.routes.remove(&dst);
                            v.scopes.remove(&dst);
                        } else {
                            v.routes.insert(dst, via);
                            v.scopes.remove(&dst);
                            if let Some(port) = scope {
                                v.scopes.insert(dst, port);
                            }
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
                        for (i, a) in v.all() {
                            let name = &s.interface(i).unwrap().name;
                            if id == BRIEF {
                                lines.push(format!(
                                    "{name} {} {a} {} link-local {}",
                                    if s.operational(i) { "up" } else { "down" },
                                    v.state(i, a.0),
                                    sund_devices::ipv6::link_local(s.interface(i).unwrap().mac)
                                ));
                            } else if s.operational(i) && v.active().any(|item| item == (i, a)) {
                                lines.push(format!("C {} via {name}", a.network()));
                            }
                        }
                        if id == TABLE {
                            for (p, &gw) in &v.routes {
                                if let Some(port) = v.gateway_port(s, *p, gw) {
                                    let suffix = if v.scopes.contains_key(p) {
                                        format!(", {}", s.interface(port).unwrap().name)
                                    } else {
                                        String::new()
                                    };
                                    lines.push(format!("S {p} via {gw}{suffix}"));
                                }
                            }
                        }
                    }
                    NEIGHBORS => {
                        for (&(i, ip), &(mac, _)) in &v.neighbors {
                            {
                                lines.push(format!(
                                    "{ip} {} {} {}",
                                    v.neighbor_state((i, ip), c.now().as_duration()),
                                    mac.to_cisco_string(),
                                    s.interface(i).unwrap().name
                                ));
                            }
                        }
                    }
                    _ => return Err("Unknown IPv6 operation"),
                }
                if lines.is_empty() && matches!(id, BRIEF | TABLE | NEIGHBORS | CLIENT | BINDINGS) {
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
