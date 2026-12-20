//! IOS configuration for Sund's single-area OSPFv2 process.
use crate::{
    Arg, CliHost, Mode, Node,
    ParamKind::{Interface, Ipv4, Number},
    Token::{Lit as L, Param as P},
    commands::with_routing_stack,
    handlers::{END, EXIT},
};
use std::net::Ipv4Addr as Ip;
use sund_devices::{Router, Switch};

pub const START: u16 = 280;
const STOP: u16 = 281;
const ID: u16 = 282;
const NETWORK: u16 = 283;
const REMOVE: u16 = 284;
pub const COST: u16 = 285;
pub const RESET: u16 = 286;
const NEIGHBORS: u16 = 287;
const DATABASE: u16 = 288;
pub const SHOW: u16 = 289;
const PASSIVE: u16 = 290;
const ACTIVE: u16 = 291;
pub const DETAIL: u16 = 292;
pub const MULTI: u16 = 293;
pub const SINGLE: u16 = 294;
pub const HELLO: u16 = 295;
const DEAD: u16 = 296;
const NO_HELLO: u16 = 297;
pub const NO_DEAD: u16 = 298;
pub const BROADCAST: u16 = 311;
const PRIORITY: u16 = 312;
pub const RESET_PRIORITY: u16 = 313;
pub fn register(global: &mut Node) -> Node {
    global.add(
        &[L("router"), L("ospf"), P(Number)],
        "Configure a single-area OSPFv2 process",
        START,
    );
    global.add(
        &[L("no"), L("router"), L("ospf"), P(Number)],
        "Remove OSPF process",
        STOP,
    );
    let mut n = Node::default();
    n.add(
        &[L("passive-interface"), P(Interface)],
        "Advertise prefix without OSPF neighbors",
        PASSIVE,
    );
    n.add(
        &[L("no"), L("passive-interface"), P(Interface)],
        "Resume OSPF neighbor discovery",
        ACTIVE,
    );
    n.add(&[L("router-id"), P(Ipv4)], "Set unique OSPF router ID", ID);
    n.add(
        &[L("network"), P(Ipv4), P(Ipv4), L("area"), P(Number)],
        "Match interface addresses by wildcard",
        NETWORK,
    );
    n.add(
        &[
            L("no"),
            L("network"),
            P(Ipv4),
            P(Ipv4),
            L("area"),
            P(Number),
        ],
        "Remove network selection",
        REMOVE,
    );
    n.add(&[L("exit")], "Global configuration", EXIT);
    n.add(&[L("end")], "Privileged EXEC", END);
    n
}
pub fn interface(n: &mut Node) {
    n.add(
        &[L("ip"), L("ospf"), L("network"), L("broadcast")],
        "Elect a designated router on a shared segment",
        BROADCAST,
    );
    n.add(
        &[L("ip"), L("ospf"), L("priority"), P(Number)],
        "Election priority (0-255, zero excludes this interface)",
        PRIORITY,
    );
    n.add(
        &[L("no"), L("ip"), L("ospf"), L("priority")],
        "Restore election priority 1",
        RESET_PRIORITY,
    );
    for (name, set, reset) in [
        ("hello-interval", HELLO, NO_HELLO),
        ("dead-interval", DEAD, NO_DEAD),
    ] {
        n.add(
            &[L("ip"), L("ospf"), L(name), P(Number)],
            "Interval in seconds (1-65535)",
            set,
        );
        n.add(
            &[L("no"), L("ip"), L("ospf"), L(name)],
            "Restore default interval",
            reset,
        );
    }
    n.add(
        &[L("ip"), L("ospf"), L("network"), L("point-to-multipoint")],
        "Discover multiple peers on one subnet",
        MULTI,
    );
    n.add(
        &[L("ip"), L("ospf"), L("network"), L("point-to-point")],
        "Limit discovery to one neighbor",
        SINGLE,
    );
    n.add(
        &[L("no"), L("ip"), L("ospf"), L("network")],
        "Restore point-to-point mode",
        SINGLE,
    );
    n.add(
        &[L("ip"), L("ospf"), L("cost"), P(Number)],
        "Outgoing cost (1-65535)",
        COST,
    );
    n.add(
        &[L("no"), L("ip"), L("ospf"), L("cost")],
        "Use bandwidth-based cost",
        RESET,
    );
}
pub fn show(n: &mut Node) {
    n.add(
        &[L("show"), L("ip"), L("ospf")],
        "OSPF process and area",
        SHOW,
    );
    n.add(
        &[L("show"), L("ip"), L("ospf"), L("neighbor")],
        "Adjacency state and dead time",
        NEIGHBORS,
    );
    n.add(
        &[L("show"), L("ip"), L("ospf"), L("neighbor"), L("detail")],
        "Show outstanding link-state requests and retransmissions",
        DETAIL,
    );
    n.add(
        &[L("show"), L("ip"), L("ospf"), L("database")],
        "Router-LSAs, ages and sequence numbers",
        DATABASE,
    );
}
pub fn execute(
    host: &mut dyn CliHost,
    mode: Mode,
    h: u16,
    args: &[Arg],
) -> Result<(), &'static str> {
    let last = args.last().unwrap().as_str();
    let number = || {
        last.parse::<u16>()
            .ok()
            .filter(|v| *v > 0)
            .ok_or("Expected 1-65535")
    };
    if h == START {
        let process = number()?;
        let node = host.node();
        return host
            .network()
            .act_on_device(node, |d, c| {
                let stack = if let Some(r) = d.as_any_mut().downcast_mut::<Router>() {
                    &mut r.stack
                } else if let Some(s) = d
                    .as_any_mut()
                    .downcast_mut::<Switch>()
                    .and_then(|sw| sw.kernel.svis.as_mut())
                {
                    &mut s.stack
                } else {
                    return Err("OSPF requires routed interfaces");
                };
                if stack.ospf.as_ref().is_some_and(|p| p.number != process) {
                    return Err("Only one OSPF process is supported");
                }
                stack.start_ospf(c, process);
                Ok(())
            })
            .ok_or("Unknown device")?;
    }
    let now = host.network().now().as_duration().as_secs();
    let rows = with_routing_stack(host, |s| -> Result<Vec<String>, &'static str> {
        let mut rows = vec![];
        let port = matches!(h, PASSIVE | ACTIVE)
            .then(|| s.logical_port(last))
            .flatten();
        let p = s.ospf.as_mut().ok_or("OSPF is not configured")?;
        match h {
            PASSIVE | ACTIVE => {
                let i = port.ok_or("Unknown routed interface")?;
                if h == PASSIVE {
                    p.passive.insert(i);
                } else {
                    p.passive.remove(&i);
                }
            }
            STOP => {
                if p.number != number()? {
                    return Err("Process ID does not match");
                }
                s.ospf = None;
            }
            ID => {
                let id: Ip = last.parse().map_err(|_| "Invalid router ID")?;
                if id.is_unspecified() || id.is_multicast() || id.is_broadcast() {
                    return Err("Expected unicast router ID");
                }
                p.configured_id = Some(id);
            }
            NETWORK | REMOVE => {
                let mut ips = args.iter().filter_map(|a| a.get(Ipv4)?.parse::<Ip>().ok());
                let pair = (
                    ips.next().ok_or("Expected address")?,
                    ips.next().ok_or("Expected wildcard")?,
                );
                let area = last.parse::<u32>().map_err(|_| "Invalid area")?;
                if h == REMOVE {
                    if p.networks.get(&pair) != Some(&area) {
                        return Err("No such network statement");
                    }
                    p.networks.remove(&pair);
                } else {
                    if p.area().is_some_and(|a| a != area) {
                        return Err("Only one OSPF area is supported");
                    }
                    p.networks.insert(pair, area);
                }
            }
            COST | RESET | MULTI | SINGLE | HELLO..=NO_DEAD | BROADCAST..=RESET_PRIORITY => {
                let Mode::IfConfig(i) = mode else {
                    return Err("Select a routed interface");
                };
                if (HELLO..=NO_DEAD).contains(&h){
                    let (hello,dead)=p.timers(i);
                    match h{
                        HELLO=>p.set_timers(i,number()?,dead),
                        DEAD=>p.set_timers(i,hello,number()?),
                        NO_HELLO=>p.set_timers(i,10,dead),
                        _=>p.set_timers(i,hello,40),
                    }
                }else if matches!(h, MULTI | SINGLE | BROADCAST) {
                    p.set_network(i,h==MULTI,h==BROADCAST);
                }else if matches!(h,PRIORITY|RESET_PRIORITY){
                    p.set_priority(i,if h==PRIORITY{last.parse::<u8>().map_err(|_|"Expected priority 0-255")?}else{1});
                } else if h == COST {
                    p.costs.insert(i, number()?);
                } else {
                    p.costs.remove(&i);
                }
            }
            NEIGHBORS | DETAIL => {
                rows.push(
                    "Neighbor ID     State     Dead time  Address          Interface".to_owned(),
                );
                for (&(i, _), n) in &p.neighbors {
                    let remaining = u64::from(p.timers(i).1).saturating_sub(now.saturating_sub(n.seen));
                    rows.push(format!(
                        "{} {} {remaining}s {} {}",
                        n.id,
                        n.state(),
                        n.address,
                        s.interfaces[i as usize].as_ref().unwrap().name
                    ));
                    if let Some(e)=p.elections.get(&i){rows.push(format!("  {} priority {}",e.role(n.address),n.priority));}
                    if h == DETAIL {
                        rows.push(format!(
                            "  Request list {}  Retransmission queue {}",
                            n.request_count(),
                            n.retransmission_count()
                        ));
                    }
                }
            }
            DATABASE => {
                rows.push("Router Link States    Age    Sequence".to_owned());
                for (id, seq, age) in p.database(now) {
                    rows.push(format!("{id} {age}s 0x{seq:08x}"));
                }
                for (dr,origin,attached) in p.network_database(){
                    rows.push(format!("Network-LSA {dr} advertising router {origin} attached {attached:?}"));
                }
            }
            SHOW => {
                for &i in &p.broadcast{
                    if let Some(iface)=s.interfaces.get(i as usize).and_then(Option::as_ref){
                        let state=match (p.elections.get(&i),iface.ip){
                            (Some(e),Some(addr))=>format!("{} DR {} BDR {}",e.role(addr),e.dr,e.bdr),
                            _=>"Inactive".into(),
                        };
                        rows.push(format!("{} broadcast priority {} {state}",iface.name,p.priority(i)));
                    }
                }
                for (&i,&(hello,dead)) in &p.intervals{
                    if let Some(iface)=s.interfaces.get(i as usize).and_then(Option::as_ref){
                        rows.push(format!("{} Hello {hello}s Dead {dead}s",iface.name));
                    }
                }
                for &i in &p.multipoint {
                    if let Some(iface) = s.interfaces.get(i as usize).and_then(Option::as_ref) {
                        rows.push(format!("{} point-to-multipoint", iface.name));
                    }
                }
                for &i in &p.passive {
                    if let Some(iface) = &s.interfaces[i as usize] {
                        rows.push(format!("Passive interface {}", iface.name));
                    }
                }
                rows.push(format!(
                    "OSPF {} router ID {} area {} default point-to-point, default Hello 10s Dead 40s",
                    p.number,
                    p.id.or(p.configured_id)
                        .map_or_else(|| "pending".into(), |i| i.to_string()),
                    p.area().map_or_else(|| "unset".into(), |a| a.to_string())
                ));
            }
            _ => unreachable!(),
        }
        Ok(rows)
    })
    .ok_or("OSPF requires routed interfaces")??;
    for line in rows {
        host.write_line(&line);
    }
    Ok(())
}
