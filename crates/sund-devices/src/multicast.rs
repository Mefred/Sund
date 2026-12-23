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
pub const LAST_LISTENER: u16 = 110;
pub const QUERY: u16 = 109;
#[derive(Clone, Debug, Default)]
pub struct Filter {
    pub end: Duration,
    pub exclude: bool,
    pub sources: BTreeMap<IpAddr, Duration>,
    leaving: bool,
}
impl Filter {
    fn apply(&mut self, r: membership::Record, now: Duration) {
        let deadline = now + Duration::from_secs(260);
        self.leaving = false;
        match r.kind {
            1..=4 => {
                self.exclude = r.kind.is_multiple_of(2);
                self.sources = r.sources.into_iter().map(|a| (a, deadline)).collect();
            }
            5 | 6 if (r.kind == 5) != self.exclude => self
                .sources
                .extend(r.sources.into_iter().map(|a| (a, deadline))),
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
    // One ordered queue and one wakeup for all VLANs and both families.
    probes: BTreeSet<(Duration, u16, IpAddr)>,
    wake: Option<Duration>,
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
        self.members.retain(|_, f| {
            f.sources.retain(|_, t| *t > now);
            f.end > now && (f.exclude || !f.sources.is_empty() || f.leaving)
        });
        self.routers.retain(|_, end| *end > now);
        self.lower.retain(|_, end| *end > now);
    }
    pub fn forget(&mut self, i: u16) {
        self.members.retain(|&(_, _, j, _), _| j != i);
        self.routers.retain(|&(_, _, j), _| j != i);
        self.lower.retain(|&(_, _, j), _| j != i);
    }
    fn leave(&mut self, ctx: &mut NetCtx, key: (u16, IpAddr, u16, MacAddr)) {
        let now = ctx.now().as_duration();
        let (v, group, _, _) = key;
        let Some(filter) = self.members.get_mut(&key) else {
            return;
        };
        if filter.leaving {
            return;
        }
        filter.leaving = true;
        filter.end = filter.end.min(now + Duration::from_secs(2));
        let family = group.is_ipv6();
        if self.querier[family as usize].is_none() || self.suppressed(v, family) {
            return;
        }
        for delay in [0, 1] {
            self.probes
                .insert((now + Duration::from_secs(delay), v, group));
        }
        self.arm(ctx);
    }
    fn suppressed(&self, v: u16, family: bool) -> bool {
        self.lower
            .range((v, family, 0)..=(v, family, u16::MAX))
            .next()
            .is_some()
    }
    fn arm(&mut self, ctx: &mut NetCtx) {
        if let Some(&(at, _, _)) = self.probes.first()
            && self.wake.is_none_or(|t| t > at)
        {
            self.wake = Some(at);
            ctx.schedule_timer(
                at.saturating_sub(ctx.now().as_duration()),
                DeviceTimerId::new(LAST_LISTENER, 0),
            );
        }
    }
    pub fn prune(&mut self, f: &Frame, v: u16, i: u16, ports: &mut Vec<u16>, ctx: &mut NetCtx) {
        let now = ctx.now().as_duration();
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
                if matches!(r.kind, 1 | 3) && r.sources.is_empty() {
                    self.leave(ctx, key);
                    continue;
                }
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
                    self.leave(ctx, key);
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
            .any(|(_, f)| f.end > now && (f.exclude || f.sources.values().any(|t| *t > now)))
        {
            ports.retain(|&j| {
                self.routers.get(&(v, v6, j)).is_some_and(|t| *t > now)
                    || self
                        .members
                        .range((v, group, j, first)..=(v, group, j, last))
                        .any(|(_, f)| {
                            f.end > now
                                && f.exclude != f.sources.get(&source).is_some_and(|t| *t > now)
                        })
            });
        }
    }
}
impl crate::SwitchKernel {
    pub fn last_listener_tick(&mut self, ctx: &mut NetCtx) {
        let now = ctx.now().as_duration();
        if self.multicast.wake != Some(now) {
            return;
        }
        self.multicast.wake = None;
        self.multicast.expire(now);
        while let Some(&(due, v, g)) = self.multicast.probes.first()
            && due <= now
        {
            let m = &mut self.multicast;
            m.probes.pop_first();
            let index = g.is_ipv6() as usize;
            if !self.vlans.contains_key(&v) || !m.enabled[index] || m.suppressed(v, g.is_ipv6()) {
                continue;
            }
            let Some(src) = m.querier[index] else {
                continue;
            };
            if m.members
                .range((v, g, 0, MacAddr([0; 6]))..=(v, g, u16::MAX, MacAddr([255; 6])))
                .any(|(_, f)| f.leaving)
                && let Some(port) = self.ports.first()
                && let Some(frame) = membership::group_query(port.mac, src, g)
            {
                self.bridge_forward(ctx, v, u16::MAX, frame);
            }
        }
        self.multicast.arm(ctx);
    }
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
            .filter(|&v| !m.suppressed(v, index == 1))
            .collect::<Vec<_>>();
        for v in vlans {
            self.bridge_forward(ctx, v, u16::MAX, frame.clone());
        }
        ctx.schedule_timer(Duration::from_secs(125), DeviceTimerId::new(QUERY, aux));
    }
}
