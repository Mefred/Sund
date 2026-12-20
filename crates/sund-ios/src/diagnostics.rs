use crate::{
    Arg, CliHost, Node,
    ParamKind::{Interface, Ipv4, Number},
    Token::{Lit as L, Param as P},
    commands::with_routing_stack,
};
use std::time::Duration;
use sund_devices::{IpStack, Pc, Router, Switch, diagnostics::Probe};
use sund_sim::NetCtx;
pub const TRACE: u16 = 320;
pub const EXTENDED: u16 = 321;
pub const ARP_TEST: u16 = 322;
pub const ANNOUNCE: u16 = 323;
pub const MTU: u16 = 324;
pub const RESET_MTU: u16 = 325;
pub const TRACK: u16 = 326;
pub const NO_TRACK: u16 = 327;
pub const SHOW_TRACK: u16 = 328;
pub const TRACK_ROUTE: u16 = 329;
pub fn register(n: &mut Node, pc: bool) {
    n.add(
        &[L(if pc { "tracert" } else { "traceroute" }), P(Ipv4)],
        "Trace IPv4 hops using ICMP echo",
        TRACE,
    );
    if !pc {
        n.add(
            &[L("show"), L("track")],
            "Show tracked interfaces",
            SHOW_TRACK,
        );
    }
    let mut paths = vec![vec![
        L("ping"),
        P(if pc { crate::ParamKind::Word } else { Ipv4 }),
    ]];
    for (name, value) in [
        ("repeat", Some(Number)),
        ("size", Some(Number)),
        ("source", Some(Ipv4)),
        ("timeout", Some(Number)),
        ("ttl", Some(Number)),
        ("df-bit", None),
    ] {
        for i in 0..paths.len() {
            let mut path = paths[i].clone();
            path.push(L(name));
            if let Some(kind) = value {
                path.push(P(kind));
            }
            n.add(&path, "Extended ICMP echo", EXTENDED);
            paths.push(path);
        }
    }
    if pc {
        n.add(
            &[L("arp"), L("probe"), P(Ipv4)],
            "Probe a candidate address for conflicts",
            ARP_TEST,
        );
        n.add(
            &[L("arp"), L("announce")],
            "Announce the current IPv4 address",
            ANNOUNCE,
        );
    }
}
pub fn global(n: &mut Node) {
    n.add(
        &[
            L("track"),
            P(Number),
            L("interface"),
            P(Interface),
            L("line-protocol"),
        ],
        "Track interface state",
        TRACK,
    );
    n.add(
        &[L("no"), L("track"), P(Number)],
        "Remove unused tracker",
        NO_TRACK,
    );
}
pub fn interface(n: &mut Node) {
    n.add(&[L("ip"), L("mtu"), P(Number)], "Set IPv4 MTU 68-1500", MTU);
    n.add(
        &[L("no"), L("ip"), L("mtu")],
        "Restore default MTU",
        RESET_MTU,
    );
}
fn act<T>(
    host: &mut dyn CliHost,
    f: impl FnOnce(&mut IpStack, &mut NetCtx) -> T,
) -> Result<T, &'static str> {
    let node = host.node();
    host.network()
        .act_on_device(node, |d, c| {
            if let Some(pc) = d.as_any_mut().downcast_mut::<Pc>() {
                return Some(f(&mut pc.stack, c));
            }
            if let Some(r) = d.as_any_mut().downcast_mut::<Router>() {
                return Some(f(&mut r.stack, c));
            }
            let k = &mut d.as_any_mut().downcast_mut::<Switch>()?.kernel;
            k.sync_svis(c);
            Some(f(&mut k.svis.as_mut()?.stack, c))
        })
        .flatten()
        .ok_or("No IP stack")
}
pub fn check_address(host: &mut dyn CliHost, ip: std::net::Ipv4Addr) -> Result<bool, &'static str> {
    for _ in 0..3 {
        act(host, |s, c| s.test_address(c, 0, ip))??;
        let finished = host.network().run_bounded(Duration::from_secs(1), 10000);
        let clear = act(host, |s, _| s.finish_address_test(0))? == Some(true);
        if !finished {
            return Err("Probe budget exceeded");
        }
        if !clear {
            return Ok(false);
        }
    }
    Ok(true)
}
pub fn announce(host: &mut dyn CliHost) -> Result<(), &'static str> {
    act(host, |s, c| s.gratuitous_arp(c, 0))?
}
pub fn execute(
    host: &mut dyn CliHost,
    h: u16,
    args: &[Arg],
    mode: crate::Mode,
) -> Result<(), &'static str> {
    let id = || {
        args.iter()
            .find_map(|a| a.get(Number))?
            .parse::<u16>()
            .ok()
            .filter(|i| *i > 0)
    };
    match h {
        TRACK | NO_TRACK | SHOW_TRACK => {
            let rows = with_routing_stack(host, |s| -> Result<Vec<String>, &'static str> {
                if h == SHOW_TRACK {
                    return Ok(s
                        .static_routes
                        .tracks
                        .iter()
                        .filter_map(|(&id, &i)| {
                            Some(format!(
                                "Track {id} Interface {} line-protocol is {}",
                                s.interface(i)?.name,
                                if s.track_up(id) { "Up" } else { "Down" }
                            ))
                        })
                        .collect());
                }
                let id = id().ok_or("Expected track ID 1-65535")?;
                if h == TRACK {
                    let port = s
                        .logical_port(args[3].as_str())
                        .filter(|p| !s.dot1q.contains_key(p))
                        .ok_or("Expected physical interface")?;
                    s.static_routes.tracks.insert(id, port);
                } else if !s.static_routes.remove_track(id) {
                    return Err("Unknown or referenced tracker");
                }
                Ok(vec![])
            })
            .ok_or("No router")??;
            for row in rows {
                host.write_line(&row);
            }
        }
        MTU | RESET_MTU => {
            let crate::Mode::IfConfig(port) = mode else {
                return Err("Expected routed interface");
            };
            let mtu = if h == MTU {
                id().ok_or("Invalid MTU")? as usize
            } else {
                1500
            };
            with_routing_stack(host, |s| s.set_mtu(port, mtu)).ok_or("No routed interface")??;
        }
        ANNOUNCE => announce(host)?,
        ARP_TEST => {
            let ip = args[2].as_str().parse().map_err(|_| "Invalid IPv4")?;
            let clear = check_address(host, ip)?;
            host.write_line(&format!(
                "{ip}: {}",
                if clear {
                    "no conflict observed"
                } else {
                    "duplicate address"
                }
            ));
        }
        _ => {
            let trace = h == TRACE;
            let dst = args[1]
                .as_str()
                .parse()
                .map_err(|_| "Expected IPv4 address")?;
            let mut opts = Probe {
                src: None,
                dst,
                ttl: 64,
                size: 100,
                df: false,
            };
            let mut repeat = if trace { 30 } else { 5 };
            let mut timeout = 2;
            let mut rest = &args[2..];
            while !rest.is_empty() {
                if rest[0].as_str() == "df-bit" {
                    opts.df = true;
                    break;
                }
                let v = rest[1].as_str();
                match rest[0].as_str() {
                    "repeat" => repeat = v.parse().map_err(|_| "Invalid repeat")?,
                    "size" => opts.size = v.parse().map_err(|_| "Invalid size")?,
                    "source" => opts.src = Some(v.parse().map_err(|_| "Invalid source")?),
                    "timeout" => timeout = v.parse().map_err(|_| "Invalid timeout")?,
                    "ttl" => opts.ttl = v.parse().map_err(|_| "Invalid TTL")?,
                    _ => return Err("Unknown ping option"),
                }
                rest = &rest[2..];
            }
            if !(1..=100).contains(&repeat) || !(1..=30).contains(&timeout) {
                return Err("Repeat 1-100, timeout 1-30");
            }
            let mut success = 0u16;
            let mut budget = 100000;
            for i in 1..=repeat {
                if trace {
                    opts.ttl = i;
                }
                match act(host, |s, c| s.probe(c, opts))? {
                    Ok(()) => {}
                    Err("Packet exceeds path MTU") => {
                        host.write_line(&format!("{i:2}  Packet exceeds path MTU"));
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                let before = host.network().stats().events_processed;
                if !host
                    .network()
                    .run_bounded(Duration::from_secs(timeout), budget)
                {
                    return Err("Probe budget exceeded");
                }
                budget = budget
                    .saturating_sub((host.network().stats().events_processed - before) as usize);
                if let Some(r) = act(host, |s, _| s.probe_result())? {
                    let label = match (r.kind, r.code) {
                        (0, _) => {
                            success += 1;
                            "Echo reply"
                        }
                        (11, _) => "Time exceeded",
                        (3, 4) => "Fragmentation needed",
                        _ => "Unreachable",
                    };
                    host.write_line(&format!(
                        "{i:2}  {}  {:.3} ms  {label}",
                        r.from,
                        r.elapsed.as_secs_f64() * 1000.
                    ));
                    if trace && r.kind != 11 {
                        break;
                    }
                } else {
                    host.write_line(&format!("{i:2}  *"));
                }
            }
            if !trace {
                host.write_line(&format!(
                    "Success rate is {} percent ({success}/{repeat})",
                    u32::from(success) * 100 / u32::from(repeat)
                ));
            }
        }
    }
    Ok(())
}
