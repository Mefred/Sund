//! Per-reporter listener filters and VLAN-scoped multicast routers.
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    time::Duration,
};
use sund_packet::{
    EtherType, Frame, MacAddr,
    membership::{self, Event},
};
use sund_sim::{NetCtx, device::DeviceTimerId};
pub const QUERY: u16 = 109;
#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub end: Duration,
    pub exclude: bool,
    pub sources: BTreeSet<IpAddr>,
}
impl Filter {
    fn apply(&mut self, r: membership::Record, now: Duration) {
        match r.kind {
            1..=4 => {
                self.exclude = r.kind.is_multiple_of(2);
                self.sources = r.sources.into_iter().collect();
            }
            5 | 6 if (r.kind == 5) != self.exclude => self.sources.extend(r.sources),
            _ => {
                for a in r.sources {
                    self.sources.remove(&a);
                }
            }
        }
        // Bound state per reporter. Flood on overflow.
        if self.sources.len() > 1024 {
            self.exclude = true;
            self.sources.clear();
        }
        self.end = now
            + Duration::from_secs(if !self.exclude && self.sources.is_empty() {
                2
            } else {
                260
            });
    }
}
#[derive(Default, Clone, Debug)]
pub struct Listeners {
    pub enabled: [bool; 2],
    pub querier: [Option<IpAddr>; 2],
    generation: [u32; 2],
    pub members: BTreeMap<(u16, IpAddr, u16, MacAddr), Filter>,
    pub routers: BTreeMap<(u16, bool, u16), Duration>,
    lower: BTreeMap<(u16, bool, u16), Duration>,
}
impl Listeners {
    pub fn restart(&mut self, ctx: &mut NetCtx, index: usize) {
        self.generation[index] = self.generation[index].wrapping_add(2);
        self.lower
            .retain(|&(_, family, _), _| usize::from(family) != index);
        if self.enabled[index] && self.querier[index].is_some() {
            ctx.schedule_timer(
                Duration::from_millis(1),
                DeviceTimerId::new(QUERY, self.generation[index] | index as u32),
            );
        }
    }
    pub fn expire(&mut self, now: Duration) {
        self.members.retain(|_, f| f.end > now);
        self.routers.retain(|_, end| *end > now);
        self.lower.retain(|_, end| *end > now);
    }
    pub fn forget(&mut self, i: u16) {
        self.members.retain(|&(_, _, j, _), _| j != i);
        self.routers.retain(|&(_, _, j), _| j != i);
        self.lower.retain(|&(_, _, j), _| j != i);
    }
    pub fn prune(&mut self, f: &Frame, v: u16, i: u16, ports: &mut Vec<u16>, now: Duration) {
        let v6 = f.ethertype == EtherType::Ipv6;
        if !self.enabled[usize::from(v6)]
            || !f.dst.is_multicast()
            || f.dst.is_broadcast()
            || f.vlans.len() > 1
            || i == u16::MAX
        {
            return;
        }
        if let Some(records) = membership::records(f) {
            self.expire(now);
            for r in records {
                let key = (v, r.group, i, f.src);
                if self.members.len() < 8192 || self.members.contains_key(&key) {
                    self.members.entry(key).or_default().apply(r, now);
                }
            }
            return;
        }
        if let Some((event, group)) = membership::message(f) {
            self.expire(now);
            let key = (v, group, i, f.src);
            match event {
                Event::Query => {
                    let until = now + Duration::from_secs(255);
                    self.routers.insert((v, v6, i), until);
                    if let (Some(local), Some(other)) =
                        (self.querier[usize::from(v6)], membership::source(f))
                        && !other.is_unspecified()
                        && other < local
                    {
                        self.lower.insert((v, v6, i), until);
                    }
                }
                Event::Report if self.members.len() < 8192 || self.members.contains_key(&key) => {
                    self.members.insert(
                        key,
                        Filter {
                            exclude: true,
                            end: now + Duration::from_secs(260),
                            ..Default::default()
                        },
                    );
                }
                Event::Leave => {
                    if let Some(filter) = self.members.get_mut(&key) {
                        filter.end = filter.end.min(now + Duration::from_secs(2))
                    }
                }
                _ => {}
            }
            return;
        }
        let (Some(group), Some(source)) = (membership::destination(f), membership::source(f))
        else {
            return;
        };
        let first = MacAddr([0; 6]);
        let last = MacAddr([255; 6]);
        if self
            .members
            .range((v, group, 0, first)..=(v, group, u16::MAX, last))
            .any(|(_, f)| f.end > now)
        {
            ports.retain(|&j| {
                self.routers.get(&(v, v6, j)).is_some_and(|t| *t > now)
                    || self
                        .members
                        .range((v, group, j, first)..=(v, group, j, last))
                        .any(|(_, f)| f.end > now && f.exclude != f.sources.contains(&source))
            });
        }
    }
}
impl crate::SwitchKernel {
    pub fn query_tick(&mut self, ctx: &mut NetCtx, aux: u32) {
        let index = (aux & 1) as usize;
        let m = &mut self.multicast;
        if aux & !1 != m.generation[index] || !m.enabled[index] {
            return;
        }
        let (Some(src), Some(port)) = (m.querier[index], self.ports.first()) else {
            return;
        };
        m.expire(ctx.now().as_duration());
        let frame = membership::query(port.mac, src);
        let vlans = self
            .vlans
            .keys()
            .copied()
            .filter(|&v| {
                m.lower
                    .range((v, index == 1, 0)..=(v, index == 1, u16::MAX))
                    .next()
                    .is_none()
            })
            .collect::<Vec<_>>();
        for v in vlans {
            self.bridge_forward(ctx, v, u16::MAX, frame.clone());
        }
        ctx.schedule_timer(Duration::from_secs(125), DeviceTimerId::new(QUERY, aux));
    }
}
