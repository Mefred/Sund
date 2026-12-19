//! RIPv2 multicast responses with a single best path per prefix.
use crate::{IpStack, Route, RouteKind};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use sund_packet::{
    EtherType, Frame, MacAddr,
    ipv4::{Ipv4Packet, Ipv4Protocol},
    udp::UdpDatagram,
};
use sund_sim::{LogKind, NetCtx, device::DeviceTimerId};

pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 9);
pub const MAC: MacAddr = MacAddr([1, 0, 94, 0, 0, 9]);
pub const TIMER: u16 = 9;
type Prefix = (Ipv4Addr, Ipv4Addr);
#[derive(Clone, Debug)]
struct Learned {
    via: Ipv4Addr,
    port: u16,
    metric: u8,
    expires: u64,
}
#[derive(Default, Clone, Debug)]
pub struct Rip {
    pub v2: bool,
    pub networks: BTreeSet<Ipv4Addr>,
    learned: BTreeMap<Prefix, Learned>,
    previous: BTreeMap<Prefix, u8>,
    poison: BTreeMap<Prefix, u64>,
    next: u64,
    dirty: bool,
}
pub fn major(ip: Ipv4Addr) -> Ipv4Addr {
    let bits = match ip.octets()[0] {
        0..=127 => 8,
        128..=191 => 16,
        _ => 24,
    };
    Ipv4Addr::from(u32::from(ip) & (u32::MAX << (32 - bits)))
}
impl Rip {
    pub fn metric(&self, network: Ipv4Addr, mask: Ipv4Addr) -> Option<u8> {
        self.learned.get(&(network, mask)).map(|r| r.metric)
    }
    fn active(&self, s: &IpStack, i: u16) -> bool {
        s.forwarding
            && self.v2
            && s.operational(i)
            && s.interface(i).is_some_and(|p| {
                p.is_usable() && p.ip.is_some_and(|ip| self.networks.contains(&major(ip)))
            })
    }
    pub fn routes<'a>(&'a self, s: &'a IpStack) -> impl Iterator<Item = Route> + 'a {
        self.learned
            .iter()
            .filter(move |(_, r)| {
                self.active(s, r.port) && s.interface(r.port).is_some_and(|p| p.on_subnet(r.via))
            })
            .map(|(&(dst, mask), r)| Route {
                dst,
                mask,
                gateway: Some(r.via),
                out_iface: r.port,
                kind: RouteKind::Rip,
                distance: 120,
            })
    }
}
impl IpStack {
    pub fn start_rip(&mut self, ctx: &mut NetCtx) {
        self.rip.get_or_insert_with(Default::default);
        if !self.rip_pending {
            self.rip_pending = true;
            ctx.schedule_timer(Duration::ZERO, DeviceTimerId::new(TIMER, 0));
        }
    }
    pub(crate) fn rip_update(&mut self, ctx: &mut NetCtx, port: u16, src: Ipv4Addr, b: &[u8]) {
        if b.len() < 24
            || b.len() > 504
            || !(b.len() - 4).is_multiple_of(20)
            || b[..4] != [2, 2, 0, 0]
            || self.owns_ip(src)
            || src.is_unspecified()
            || src.is_broadcast()
            || src.is_multicast()
            || !self.interface(port).is_some_and(|p| p.on_subnet(src))
            || !self.rip.as_ref().is_some_and(|r| r.active(self, port))
        {
            return;
        }
        let now = ctx.now().as_duration().as_secs();
        let rip = self.rip.as_mut().unwrap();
        for entry in b[4..].as_chunks::<20>().0 {
            let number = |i: usize| u32::from_be_bytes(entry[i..i + 4].try_into().unwrap());
            let (net, mask, metric) = (number(4), number(8), number(16));
            if entry[..2] != [0, 2]
                || number(12) != 0
                || mask.leading_ones() != mask.count_ones()
                || net & !mask != 0
                || net >= 0xe0000000
                || !(1..=16).contains(&metric)
            {
                continue;
            }
            let key = (Ipv4Addr::from(net), Ipv4Addr::from(mask));
            let old = rip.learned.get(&key);
            let same = old.is_some_and(|r| r.via == src && r.port == port);
            if metric == 16 {
                if same {
                    rip.learned.remove(&key);
                    rip.dirty = true;
                }
                continue;
            }
            let metric = metric as u8;
            if !same && old.is_some_and(|r| (r.metric, r.via, r.port) <= (metric, src, port)) {
                continue;
            }
            if old.is_none() && rip.learned.len() >= 4096 {
                continue;
            }
            if !same || old.is_some_and(|r| r.metric != metric) {
                rip.dirty = true;
                ctx.log(
                    LogKind::Info,
                    Some(port),
                    format!(
                        "RIP learned {}/{} via {src} metric {metric}",
                        key.0,
                        mask.count_ones()
                    ),
                );
            }
            rip.learned.insert(
                key,
                Learned {
                    via: src,
                    port,
                    metric,
                    expires: now + 180,
                },
            );
        }
    }
    pub(crate) fn rip_tick(&mut self, ctx: &mut NetCtx) {
        let Some(mut r) = self.rip.take() else {
            self.rip_pending = false;
            return;
        };
        let now = ctx.now().as_duration().as_secs();
        ctx.schedule_timer(Duration::from_secs(1), DeviceTimerId::new(TIMER, 0));
        let active: Vec<_> = self
            .configured_interfaces()
            .filter(|p| r.active(self, p.port))
            .map(|p| (p.port, p.ip.unwrap(), p.mac, p.network().unwrap()))
            .collect();
        r.learned.retain(|_, e| {
            e.expires > now
                && active.iter().any(|p| p.0 == e.port)
                && self.interface(e.port).is_some_and(|p| p.on_subnet(e.via))
        });
        let mut table: BTreeMap<_, _> = r
            .learned
            .iter()
            .map(|(&k, e)| (k, (e.metric + 1).min(16)))
            .collect();
        for &(_, _, _, key) in &active {
            table.insert(key, 1);
        }
        for key in r.previous.keys() {
            if !table.contains_key(key) && r.poison.len() < 4096 {
                r.poison.insert(*key, now + 120);
            }
        }
        r.poison
            .retain(|k, until| *until > now && !table.contains_key(k));
        if r.dirty || now >= r.next || r.previous != table {
            if now >= r.next {
                r.next = now + 30
            }
            r.previous = table.clone();
            r.dirty = false;
            for &key in r.poison.keys() {
                table.insert(key, 16);
            }
            for (port, src, mac, _) in active {
                let mut entries = table.iter().peekable();
                while entries.peek().is_some() {
                    let mut data = vec![2, 2, 0, 0];
                    for (&key, &metric) in entries.by_ref().take(25) {
                        let metric =
                            if metric > 1 && r.learned.get(&key).is_some_and(|e| e.port == port) {
                                16
                            } else {
                                metric
                            };
                        data.extend([0, 2, 0, 0]);
                        data.extend(key.0.octets());
                        data.extend(key.1.octets());
                        data.extend([0; 4]);
                        data.extend(u32::from(metric).to_be_bytes());
                    }
                    let udp = UdpDatagram::new(520, 520, data)
                        .with_checksum(IpAddr::V4(src), IpAddr::V4(GROUP));
                    let mut ip = Ipv4Packet::new(src, GROUP, Ipv4Protocol::Udp, udp.encode());
                    ip.ttl = 1;
                    self.emit(
                        ctx,
                        port,
                        Frame::new(MAC, mac, EtherType::Ipv4, ip.encode()),
                    );
                }
            }
        }
        self.rip = Some(r);
    }
}
