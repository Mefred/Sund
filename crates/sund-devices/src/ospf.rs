//! Single-area, numbered point-to-point and point-to-multipoint OSPFv2.
mod exchange;
use crate::{IpStack, Route, RouteKind};
use exchange::{Exchange, State};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap},
    net::Ipv4Addr as Ip,
    time::Duration,
};
use sund_packet::{
    EtherType, Frame,
    ipv4::{Ipv4Packet, Ipv4Protocol},
    ospf::{self, Link, Lsa, Message, Packet},
};
use sund_sim::{LogKind, NetCtx, device::DeviceTimerId};

pub const TIMER: u16 = 15;
type Prefix = (Ip, Ip);
#[derive(Clone, Debug)]
pub struct Neighbor {
    pub id: Ip,
    pub address: Ip,
    pub seen: u64,
    exchange: Exchange,
    // Last send time by origin. A new instance replaces the old retransmission.
    pending: BTreeMap<Ip, u64>,
}
impl Neighbor {
    pub fn state(&self) -> &'static str {
        match self.exchange.state {
            State::Init => "Init",
            State::ExStart => "ExStart",
            State::Exchange => "Exchange",
            State::Loading => "Loading",
            State::Full => "Full",
        }
    }
    pub fn request_count(&self) -> usize {
        self.exchange.requested()
    }
    pub fn retransmission_count(&self) -> usize {
        self.pending.len()
    }
    fn full(&self) -> bool {
        self.exchange.state == State::Full
    }
}
#[derive(Clone, Debug)]
struct Entry {
    lsa: Lsa,
    received: u64,
}
impl Entry {
    fn update(&self, now: u64) -> Message {
        let mut lsa = self.lsa.clone();
        lsa.age = (self.age(now) + 1).min(3600) as u16;
        Message::Update(lsa)
    }
    fn age(&self, now: u64) -> u64 {
        u64::from(self.lsa.age) + now.saturating_sub(self.received)
    }
}
#[derive(Clone, Debug, Default)]
pub struct Process {
    pub number: u16,
    pub configured_id: Option<Ip>,
    pub id: Option<Ip>,
    pub networks: BTreeMap<Prefix, u32>,
    pub passive: BTreeSet<u16>,
    pub costs: BTreeMap<u16, u16>,
    pub multipoint: BTreeSet<u16>,
    pub intervals: BTreeMap<u16, (u16, u16)>,
    pub neighbors: BTreeMap<(u16, Ip), Neighbor>,
    db: BTreeMap<Ip, Entry>,
    paths: BTreeMap<Prefix, (u32, Route)>,
    hello: BTreeMap<u16, u64>,
    dirty: bool,
    running_area: Option<u32>,
}
impl Process {
    pub fn timers(&self, i: u16) -> (u16, u16) {
        self.intervals.get(&i).copied().unwrap_or((10, 40))
    }
    pub fn set_timers(&mut self, i: u16, hello: u16, dead: u16) {
        if self.timers(i) == (hello, dead) {
            return;
        }
        if (hello, dead) == (10, 40) {
            self.intervals.remove(&i);
        } else {
            self.intervals.insert(i, (hello, dead));
        }
        self.reset_port(i);
    }
    fn reset_port(&mut self, port: u16) {
        self.neighbors.retain(|&(i, _), _| i != port);
        self.hello.remove(&port);
        self.dirty = true;
    }
    pub fn set_multipoint(&mut self, port: u16, enabled: bool) {
        let changed = if enabled {
            self.multipoint.insert(port)
        } else {
            self.multipoint.remove(&port)
        };
        if changed {
            self.reset_port(port);
        }
    }
    pub fn database(&self, now: u64) -> impl Iterator<Item = (Ip, i32, u64)> + '_ {
        self.db
            .iter()
            .map(move |(&id, e)| (id, e.lsa.sequence, e.age(now)))
    }
    pub fn cost(&self, net: Ip, mask: Ip) -> Option<u32> {
        self.paths.get(&(net, mask)).map(|x| x.0)
    }
    pub fn routes<'a>(&'a self, s: &'a IpStack) -> impl Iterator<Item = Route> + 'a {
        self.paths
            .values()
            .filter(move |(_, r)| {
                self.active(s, r.out_iface)
                    && s.interface(r.out_iface)
                        .is_some_and(|p| p.on_subnet(r.gateway.unwrap()))
            })
            .map(|(_, r)| r.clone())
    }
    pub fn area(&self) -> Option<u32> {
        self.networks.values().next().copied()
    }
    fn active(&self, s: &IpStack, i: u16) -> bool {
        s.forwarding
            && s.operational(i)
            && s.interface(i).is_some_and(|p| {
                p.is_usable()
                    && self.networks.keys().any(|&(net, wild)| {
                        (u32::from(p.ip.unwrap()) ^ u32::from(net)) & !u32::from(wild) == 0
                    })
            })
    }
    fn send(&self, s: &mut IpStack, c: &mut NetCtx, i: u16, peer: Option<Ip>, message: Message) {
        let Some(iface) = s.interface(i) else { return };
        let (Some(router), Some(area), Some(src)) = (self.id, self.area(), iface.ip) else {
            return;
        };
        let Some(bytes) = (Packet {
            router,
            area,
            message,
        })
        .encode() else {
            return;
        };
        let mut ip = Ipv4Packet::new(src, ospf::GROUP, Ipv4Protocol::Other(89), bytes);
        ip.ttl = 1;
        if let Some(dst) = peer.filter(|_| self.multipoint.contains(&i)) {
            ip.dst = dst;
            let _ = s.send_via_arp(c, i, dst, ip.encode());
            return;
        }
        s.emit(
            c,
            i,
            Frame::new(ospf::MAC, iface.mac, EtherType::Ipv4, ip.encode()),
        );
    }
    fn install(&mut self, lsa: Lsa, now: u64, except: Option<(u16, Ip)>) {
        for (&port, n) in &mut self.neighbors {
            if n.exchange.state != State::Init && Some(port) != except {
                n.pending.insert(lsa.origin, 0);
            }
        }
        self.db.insert(lsa.origin, Entry { lsa, received: now });
        self.dirty = true;
    }
    fn receive(&mut self, s: &mut IpStack, c: &mut NetCtx, i: u16, ip: &Ipv4Packet) {
        if self.passive.contains(&i)
            || !self.active(s, i)
            || ip.ttl != 1
            || ip.fragment_offset != 0
            || ip.more_fragments
            || s.owns_ip(ip.src)
            || ip.src.is_multicast()
            || ip.src.is_unspecified()
        {
            return;
        }
        let Some(p) = Packet::decode(&ip.payload) else {
            return;
        };
        let Some(me) = self.id else { return };
        let iface = s.interface(i).unwrap();
        if p.router == me || Some(p.area) != self.area() || !iface.on_subnet(ip.src) {
            return;
        }
        let now = c.now().as_duration().as_secs();
        let key = (i, ip.src);
        if let Message::Hello {
            mask,
            hello,
            dead,
            seen,
        } = p.message
        {
            let (expected, timeout) = self.timers(i);
            if hello != expected || dead != u32::from(timeout) {
                c.log(LogKind::FrameDrop,Some(i),format!("OSPF timer mismatch from {}: Hello {hello} Dead {dead}, expected {expected}/{timeout}",ip.src));
                return;
            }
            if Some(mask) != iface.mask {
                return;
            }
            let first = !self.neighbors.contains_key(&key);
            if self.neighbors.iter().any(|(&(port, addr), n)| {
                port == i
                    && ((addr == ip.src && n.id != p.router)
                        || (addr != ip.src && (!self.multipoint.contains(&i) || n.id == p.router)))
            }) {
                c.log(
                    LogKind::FrameDrop,
                    Some(i),
                    "OSPF conflicting peer or multiple peers on point-to-point port",
                );
                return;
            }
            // Reserve room for every active stub in the single Router-LSA.
            if first && self.neighbors.len() >= ospf::MAX_LINKS / 2 {
                c.log(LogKind::FrameDrop, Some(i), "OSPF neighbor limit reached");
                return;
            }
            let n = self.neighbors.entry(key).or_insert_with(|| Neighbor {
                id: p.router,
                address: ip.src,
                seen: now,
                exchange: Exchange::default(),
                pending: BTreeMap::new(),
            });
            n.seen = now;
            let two = seen.contains(&me);
            if first || (n.exchange.state != State::Init) != two {
                n.pending.clear();
                n.exchange = if two {
                    Exchange::start(me > p.router, now, &self.db)
                } else {
                    Exchange::default()
                };
                self.hello.remove(&i);
                self.dirty = true;
                c.log(
                    LogKind::Info,
                    Some(i),
                    format!("OSPF neighbor {} {}", p.router, n.state()),
                );
            }
            return;
        }
        let Some(n) = self
            .neighbors
            .get_mut(&key)
            .filter(|n| n.exchange.state != State::Init && n.id == p.router && n.address == ip.src)
        else {
            return;
        };
        match p.message {
            Message::Description(d) => {
                let before = n.exchange.state;
                let reply = n.exchange.receive(d, &self.db, now);
                if before != n.exchange.state {
                    c.log(
                        LogKind::Info,
                        Some(i),
                        format!("OSPF neighbor {} {}", n.id, n.state()),
                    );
                    self.dirty = true;
                }
                let request = if n.exchange.state == State::Loading {
                    n.exchange.poll(now, &self.db)
                } else {
                    None
                };
                for m in reply.into_iter().chain(request) {
                    self.send(s, c, i, Some(ip.src), m);
                }
            }
            _ if n.exchange.state == State::ExStart => (),
            Message::Request(ids) => {
                for origin in ids.into_iter().collect::<BTreeSet<_>>() {
                    if let Some(e) = self.db.get(&origin) {
                        self.neighbors
                            .get_mut(&key)
                            .unwrap()
                            .pending
                            .insert(origin, now + 5);
                        self.send(s, c, i, Some(ip.src), e.update(now));
                    }
                }
            }
            Message::Ack(h) => {
                let origin = Ip::from(<[u8; 4]>::try_from(&h[8..12]).unwrap());
                if self
                    .db
                    .get(&origin)
                    .and_then(|e| e.lsa.header())
                    .is_some_and(|a| a[2..] == h[2..])
                {
                    n.pending.remove(&origin);
                }
            }
            Message::Update(lsa) => {
                let origin = lsa.origin;
                if origin.is_unspecified() || origin.is_multicast() || origin.is_broadcast() {
                    return;
                }
                let old = self.db.get(&origin).map(|e| e.lsa.sequence);
                if old.is_none() && self.db.len() >= 512 {
                    return;
                }
                self.send(s, c, i, Some(ip.src), Message::Ack(lsa.header().unwrap()));
                if origin == me {
                    if (old.is_none_or(|seq| seq < lsa.sequence)
                        || self.db.get(&me).is_some_and(|e| {
                            e.lsa.sequence == lsa.sequence && e.lsa.links != lsa.links
                        }))
                        && lsa.sequence < i32::MAX
                        && let Some(local) = self.db.get_mut(&me)
                    {
                        local.lsa.sequence = lsa.sequence;
                        local.received = now;
                        local.lsa.age = 1800;
                    }
                } else if old.is_none_or(|seq| lsa.sequence > seq) {
                    self.install(lsa, now, Some(key));
                } else if old.is_some_and(|seq| seq > lsa.sequence) {
                    self.neighbors
                        .get_mut(&key)
                        .unwrap()
                        .pending
                        .insert(origin, 0);
                }
            }
            _ => {}
        }
    }
    fn tick(&mut self, s: &mut IpStack, c: &mut NetCtx) {
        let now = c.now().as_duration().as_secs();
        let Some(id) = self.configured_id.or(self.id).or_else(|| {
            s.configured_interfaces()
                .filter(|p| p.is_usable())
                .filter_map(|p| p.ip)
                .max()
        }) else {
            return;
        };
        if self.id != Some(id) || self.running_area != self.area() {
            self.running_area = self.area();
            self.id = Some(id);
            self.neighbors.clear();
            self.db.clear();
            self.hello.clear();
            self.paths.clear();
        }
        let ports: Vec<_> = s
            .configured_interfaces()
            .filter(|p| self.active(s, p.port))
            .map(|p| p.port)
            .collect();
        if ports.len() > ospf::MAX_LINKS / 2 {
            c.log(
                LogKind::Info,
                None,
                "OSPF process suspended: exceeds 59 active interfaces",
            );
            self.paths.clear();
            self.neighbors.clear();
            self.db.clear();
            return;
        }
        self.neighbors.retain(|&(i, _), n| {
            // A peer can keep sending Hellos after losing its exchange
            // state. Restart with a one-way Hello if summaries stop advancing.
            let stalled = n.exchange.stalled(now);
            let up = !stalled
                && !self.passive.contains(&i)
                && ports.contains(&i)
                && now.saturating_sub(n.seen)
                    < u64::from(self.intervals.get(&i).map_or(40, |t| t.1))
                && s.interface(i).is_some_and(|p| p.on_subnet(n.address));
            if !up {
                self.hello.remove(&i);
                c.log(
                    LogKind::Info,
                    Some(i),
                    format!(
                        "OSPF neighbor {} down{}",
                        n.id,
                        if stalled { " (exchange stalled)" } else { "" }
                    ),
                );
                self.dirty = true;
            }
            up
        });
        self.hello
            .retain(|i, _| ports.contains(i) && !self.passive.contains(i));
        let mut links = vec![];
        for i in ports {
            let iface = s.interface(i).unwrap();
            let (network, mask) = iface.network().unwrap();
            let local = iface.ip.unwrap();
            let cost = self.costs.get(&i).copied().unwrap_or_else(|| {
                (100_000_000 / iface.bandwidth_bps.max(1)).clamp(1, 65535) as u16
            });
            // A multipoint transit advertises the local endpoint as a host
            // route. Other addresses on the subnet may require separate hops.
            links.push(
                if self.multipoint.contains(&i) && !self.passive.contains(&i) {
                    Link::Stub {
                        network: local,
                        mask: Ip::BROADCAST,
                        cost: 0,
                    }
                } else {
                    Link::Stub {
                        network,
                        mask,
                        cost,
                    }
                },
            );
            if self.passive.contains(&i) {
                continue;
            }
            if self.hello.get(&i).is_none_or(|&due| now >= due) {
                let (hello, dead) = self.timers(i);
                self.send(
                    s,
                    c,
                    i,
                    None,
                    Message::Hello {
                        mask,
                        hello,
                        dead: u32::from(dead),
                        seen: self
                            .neighbors
                            .range((i, Ip::UNSPECIFIED)..=(i, Ip::BROADCAST))
                            .map(|(_, n)| n.id)
                            .collect(),
                    },
                );
                self.hello.insert(i, now + u64::from(hello));
            }
            let mut messages = Vec::new();
            for (_, n) in self
                .neighbors
                .range_mut((i, Ip::UNSPECIFIED)..=(i, Ip::BROADCAST))
            {
                let before = n.exchange.state;
                let request = n.exchange.poll(now, &self.db);
                if n.exchange.state != before {
                    self.dirty = true;
                    c.log(
                        LogKind::Info,
                        Some(i),
                        format!("OSPF neighbor {} {}", n.id, n.state()),
                    );
                }
                if let Some(m) = request {
                    messages.push((n.address, m));
                }
                if n.full() {
                    links.push(Link::Peer {
                        router: n.id,
                        local,
                        cost,
                    });
                }
            }
            for (addr, m) in messages {
                self.send(s, c, i, Some(addr), m);
            }
        }
        let len = self.db.len();
        self.db
            .retain(|&origin, e| origin == id || e.age(now) < 3600);
        self.dirty |= len != self.db.len();
        let local = self.db.get(&id);
        if local.is_none_or(|e| e.lsa.links != links || e.age(now) >= 1800) {
            let sequence = local.map_or(i32::MIN + 1, |e| e.lsa.sequence.saturating_add(1));
            self.install(
                Lsa {
                    origin: id,
                    age: 0,
                    sequence,
                    links,
                },
                now,
                None,
            );
        }
        for (&(i, addr), n) in &self.neighbors {
            if n.exchange.state == State::ExStart {
                continue;
            }
            for (&origin, &due) in &n.pending {
                if now < due {
                    continue;
                }
                if let Some(e) = self.db.get(&origin) {
                    self.send(s, c, i, Some(addr), e.update(now));
                }
            }
        }
        for n in self.neighbors.values_mut() {
            n.pending.retain(|k, due| {
                if *due <= now {
                    *due = now + 5;
                }
                self.db.contains_key(k)
            });
        }
        if self.dirty {
            self.spf(s, id);
            self.dirty = false;
        }
    }
    // Dijkstra over reciprocal advertisements. Carry the first-hop adjacency
    // along the path, with deterministic router ID and local port tie breaks.
    fn spf(&mut self, s: &IpStack, id: Ip) {
        self.paths.clear();
        let mut queue = BinaryHeap::from([Reverse((0u32, Ip::UNSPECIFIED, 0u16, id))]);
        let mut visited = std::collections::BTreeSet::new();
        while let Some(Reverse((distance, via, port, current))) = queue.pop() {
            if !visited.insert(current) {
                continue;
            }
            let Some(entry) = self.db.get(&current) else {
                continue;
            };
            for link in &entry.lsa.links {
                match *link {
                    Link::Peer {
                        router,
                        local,
                        cost,
                    } => {
                        if visited.contains(&router)
                            || !self.db.get(&router).is_some_and(|e| {
                                e.lsa
                                    .links
                                    .iter()
                                    .any(|l| matches!(l,Link::Peer{router,..} if *router==current))
                            })
                        {
                            continue;
                        }
                        let (hop, out) = if current == id {
                            let Some((&(i, _), n)) = self.neighbors.iter().find(|(key, n)| {
                                n.full()
                                    && n.id == router
                                    && s.interface(key.0).is_some_and(|p| p.ip == Some(local))
                            }) else {
                                continue;
                            };
                            (n.address, i)
                        } else {
                            (via, port)
                        };
                        queue.push(Reverse((distance + u32::from(cost), hop, out, router)));
                    }
                    Link::Stub {
                        network,
                        mask,
                        cost,
                    } if current != id => {
                        let metric = distance + u32::from(cost);
                        let key = (network, mask);
                        if self.paths.get(&key).is_none_or(|(d, r)| {
                            (metric, via, port) < (*d, r.gateway.unwrap(), r.out_iface)
                        }) {
                            self.paths.insert(
                                key,
                                (
                                    metric,
                                    Route {
                                        dst: network,
                                        mask,
                                        gateway: Some(via),
                                        out_iface: port,
                                        distance: 110,
                                        kind: RouteKind::Ospf,
                                    },
                                ),
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}
impl IpStack {
    pub(crate) fn ospf_config(&self, lines: &mut Vec<String>) {
        if let Some(p) = &self.ospf {
            lines.push(format!("router ospf {}", p.number));
            if let Some(id) = p.configured_id {
                lines.push(format!(" router-id {id}"));
            }
            for ((net, wild), area) in &p.networks {
                lines.push(format!(" network {net} {wild} area {area}"));
            }
            lines.push("exit".into());
        }
    }
    // Replay after interface creation, including SVIs and subinterfaces.
    pub(crate) fn passive_config(&self, lines: &mut Vec<String>) {
        if let Some(p) = self.ospf.as_ref().filter(|p| !p.passive.is_empty()) {
            lines.push(format!("router ospf {}", p.number));
            for &i in &p.passive {
                if let Some(iface) = self.interface(i) {
                    lines.push(format!(" passive-interface {}", iface.name));
                }
            }
            lines.push("exit".into());
        }
    }
    pub fn start_ospf(&mut self, c: &mut NetCtx, number: u16) {
        self.ospf.get_or_insert_with(|| {
            Box::new(Process {
                number,
                ..Default::default()
            })
        });
        if !self.ospf_pending {
            self.ospf_pending = true;
            c.schedule_timer(Duration::ZERO, DeviceTimerId::new(TIMER, 0));
        }
    }
    pub(crate) fn ospf_tick(&mut self, c: &mut NetCtx) {
        let Some(mut p) = self.ospf.take() else {
            self.ospf_pending = false;
            return;
        };
        p.tick(self, c);
        self.ospf = Some(p);
        c.schedule_timer(Duration::from_secs(1), DeviceTimerId::new(TIMER, 0));
    }
    pub(crate) fn ospf_receive(&mut self, c: &mut NetCtx, i: u16, ip: &Ipv4Packet) {
        if let Some(mut p) = self.ospf.take() {
            p.receive(self, c, i, ip);
            self.ospf = Some(p);
        }
    }
}
