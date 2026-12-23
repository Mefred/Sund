//! Per-device discovery agent. Never infer neighbors from the topology graph.
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use sund_packet::{
    Frame, MacAddr,
    discovery::{Advertisement, Protocol},
};
use sund_sim::{
    LogKind, NetCtx,
    device::{DeviceTimerId, PortDesc, PortType},
};

pub const TICK: u16 = 108;
#[derive(Clone, Debug)]
pub struct Neighbor {
    pub system: String,
    pub port: String,
    pub mac: MacAddr,
    pub router: bool,
    pub expires: Duration,
}
#[derive(Default, Clone, Debug)]
pub struct Discovery {
    pub enabled: BTreeSet<Protocol>,
    pub no_tx: BTreeSet<(Protocol, u16)>,
    pub no_rx: BTreeSet<(Protocol, u16)>,
    pub neighbors: BTreeMap<(Protocol, u16), Neighbor>,
    next: BTreeMap<Protocol, Duration>,
    due: Option<Duration>,
    generation: u32,
}
impl Discovery {
    pub fn reset(&mut self) {
        *self = Self {
            generation: self.generation.wrapping_add(1),
            ..Default::default()
        };
    }
    pub fn forget(&mut self, i: u16) {
        self.neighbors.retain(|&(_, j), _| j != i);
    }
    pub fn configure(&mut self, ctx: &mut NetCtx, p: Protocol, enabled: bool) {
        if enabled {
            if self.enabled.insert(p) {
                self.next.insert(p, ctx.now().as_duration());
            }
        } else {
            self.enabled.remove(&p);
            self.next.remove(&p);
            self.neighbors.retain(|&(kind, _), _| kind != p);
        }
        self.schedule(ctx)
    }
    fn schedule(&mut self, ctx: &mut NetCtx) {
        let next = self
            .next
            .values()
            .copied()
            .chain(self.neighbors.values().map(|n| n.expires))
            .min();
        if next == self.due {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        self.due = next;
        if let Some(t) = next {
            ctx.schedule_timer(
                t.saturating_sub(ctx.now().as_duration()),
                DeviceTimerId::new(TICK, self.generation),
            );
        }
    }
    pub fn receive(&mut self, ctx: &mut NetCtx, i: u16, f: &Frame) -> bool {
        let Some(p) = Protocol::classify(f) else {
            return false;
        };
        if !self.enabled.contains(&p) || self.no_rx.contains(&(p, i)) {
            return true;
        }
        if let Some(a) = Advertisement::parse(f) {
            if a.ttl == 0 {
                self.neighbors.remove(&(p, i));
            } else {
                self.neighbors.insert(
                    (p, i),
                    Neighbor {
                        system: a.system.into(),
                        port: a.port.into(),
                        mac: f.src,
                        router: a.router,
                        expires: ctx.now().as_duration() + Duration::from_secs(a.ttl.into()),
                    },
                );
            }
            self.schedule(ctx)
        }
        true
    }
    pub fn tick(
        &mut self,
        ctx: &mut NetCtx,
        id: u32,
        name: &str,
        ports: &[PortDesc],
        router: bool,
        up: impl Fn(u16) -> bool,
    ) {
        if id != self.generation {
            return;
        }
        self.due = None;
        let now = ctx.now().as_duration();
        self.neighbors.retain(|&(p, i), n| {
            if n.expires <= now || !up(i) {
                ctx.log(
                    LogKind::Info,
                    Some(i),
                    format!("{} neighbor {} expired", p.name(), n.system),
                );
                false
            } else {
                true
            }
        });
        for (&p, t) in &mut self.next {
            if *t > now {
                continue;
            }
            let (interval, ttl) = match p {
                Protocol::Cdp => (60, 180),
                Protocol::Lldp => (30, 120),
            };
            *t = now + Duration::from_secs(interval);
            for (j, port) in ports.iter().enumerate() {
                let i = j as u16;
                if !matches!(
                    port.port_type,
                    PortType::Ethernet | PortType::GigabitEthernet
                ) || self.no_tx.contains(&(p, i))
                    || !up(i)
                    || ctx.link_on_port(i).is_none()
                {
                    continue;
                }
                let a = Advertisement {
                    system: name,
                    port: &port.name,
                    ttl,
                    router,
                };
                if let Some(f) = a.frame(p, crate::interface_mac(ctx.node(), i)) {
                    ctx.transmit(i, f);
                }
            }
        }
        self.schedule(ctx);
    }
    pub fn config(&self, ports: &[PortDesc], lines: &mut Vec<String>) {
        for p in &self.enabled {
            lines.push(format!("{} run", p.name().to_ascii_lowercase()))
        }
        for (i, port) in ports.iter().enumerate() {
            let i = i as u16;
            for (p, set, cmd) in [
                (Protocol::Cdp, &self.no_tx, "cdp enable"),
                (Protocol::Lldp, &self.no_tx, "lldp transmit"),
                (Protocol::Lldp, &self.no_rx, "lldp receive"),
            ] {
                if set.contains(&(p, i)) {
                    lines.extend([
                        format!("interface {}", port.name),
                        format!(" no {cmd}"),
                        "exit".into(),
                    ]);
                }
            }
        }
    }
}
