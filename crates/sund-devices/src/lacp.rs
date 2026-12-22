//! Point-to-point EtherChannel. Protocols share partner selection, not wire messages.
use crate::SwitchPort;
use std::{collections::BTreeMap, time::Duration};
use sund_packet::pagp::{Advertisement, Identity};
use sund_packet::{EtherType, Frame, MacAddr};
use sund_sim::NetCtx;
pub const GROUP: MacAddr = MacAddr([1, 128, 194, 0, 0, 2]);
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Actor {
    system: [u8; 6],
    key: u16,
    port: u16,
    state: u8,
}
impl Actor {
    fn identity(self) -> Identity {
        Identity {
            device: MacAddr(self.system),
            port: self.port,
            group: self.key,
        }
    }
    fn from_identity(id: Identity) -> Self {
        Self {
            system: id.device.0,
            port: id.port,
            key: id.group,
            state: 0,
        }
    }
    fn write(self, b: &mut [u8], kind: u8) {
        b[..4].copy_from_slice(&[kind, 20, 128, 0]);
        b[4..10].copy_from_slice(&self.system);
        b[10..12].copy_from_slice(&self.key.to_be_bytes());
        b[12..14].copy_from_slice(&32768u16.to_be_bytes());
        b[14..16].copy_from_slice(&self.port.to_be_bytes());
        b[16] = self.state;
    }
    fn parse(b: &[u8], kind: u8) -> Option<Self> {
        if b.get(..2)? != [kind, 20] {
            return None;
        }
        Some(Self {
            system: b.get(4..10)?.try_into().ok()?,
            key: u16::from_be_bytes(b.get(10..12)?.try_into().ok()?),
            port: u16::from_be_bytes(b.get(14..16)?.try_into().ok()?),
            state: *b.get(16)?,
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Active,
    Passive,
    On,
    Auto,
    Desirable,
}
impl Mode {
    /// Stable SBF order. Append new modes without renumbering existing ones.
    pub const ALL: [Self; 5] = [
        Self::Active,
        Self::Passive,
        Self::On,
        Self::Auto,
        Self::Desirable,
    ];
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Passive => "passive",
            Self::On => "on",
            Self::Auto => "auto",
            Self::Desirable => "desirable",
        }
    }
    pub fn protocol(self) -> &'static str {
        match self {
            Self::On => "Static",
            Self::Auto | Self::Desirable => "PAgP",
            _ => "LACP",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Balance {
    #[default]
    Mac,
    SrcMac,
    DstMac,
    Ip,
    SrcIp,
    DstIp,
}
impl Balance {
    pub const ALL: [Self; 6] = [
        Self::Mac,
        Self::SrcMac,
        Self::DstMac,
        Self::Ip,
        Self::SrcIp,
        Self::DstIp,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Mac => "src-dst-mac",
            Self::SrcMac => "src-mac",
            Self::DstMac => "dst-mac",
            Self::Ip => "src-dst-ip",
            Self::SrcIp => "src-ip",
            Self::DstIp => "dst-ip",
        }
    }
    fn hash(self, f: &Frame) -> usize {
        let mac = (&f.src.0[..], &f.dst.0[..]);
        let p = &f.payload;
        // Use only network addresses so fragments stay on one member.
        let (src, dst) = if matches!(self, Self::Ip | Self::SrcIp | Self::DstIp) {
            match f.ethertype {
                EtherType::Ipv4 if p.len() >= 20 && p[0] >> 4 == 4 && p[0] & 15 >= 5 => {
                    (&p[12..16], &p[16..20])
                }
                EtherType::Ipv6 if p.len() >= 40 && p[0] >> 4 == 6 => (&p[8..24], &p[24..40]),
                _ => mac,
            }
        } else {
            mac
        };
        let (a, b) = match self {
            Self::SrcMac | Self::SrcIp => (src, &[][..]),
            Self::DstMac | Self::DstIp => (&[][..], dst),
            _ => (src, dst),
        };
        a.iter()
            .chain(b)
            .fold(0u32, |h, b| h.wrapping_mul(31) ^ u32::from(*b)) as usize
    }
}

#[derive(Clone, Debug, Default)]
pub struct Channels {
    pub balance: Balance,
    pub minimum: BTreeMap<u16, u16>,
    pub disabled: std::collections::BTreeSet<u16>,
    pub config: BTreeMap<u16, (u16, Mode)>,
    received: BTreeMap<u16, (Actor, Actor, Duration)>,
    // Map collecting physical ports to a single STP/FDB representative.
    selected: BTreeMap<u16, u16>,
}
/// Most recent advertisement on one physical link.
#[derive(Clone, Copy, Debug)]
pub struct Neighbor {
    pub system: MacAddr,
    pub port: u16,
    pub group: u16,
    pub seen: Duration,
    pub synchronized: bool,
}
impl Channels {
    pub fn neighbor(&self, i: u16) -> Option<Neighbor> {
        let &(a, _, seen) = self.received.get(&i)?;
        Some(Neighbor {
            system: MacAddr(a.system),
            port: a.port,
            group: a.key,
            seen,
            synchronized: a.state & 8 != 0,
        })
    }
    /// Emit one row per operational bridge interface.
    pub fn bridge_name(&self, port: &SwitchPort) -> Option<String> {
        if self.logical(port.index) != Some(port.index) {
            return None;
        }
        Some(
            self.config
                .get(&port.index)
                .map_or_else(|| port.name.clone(), |(g, _)| format!("Po{g}")),
        )
    }

    pub fn members(&self, group: u16) -> Vec<u16> {
        self.config
            .iter()
            .filter_map(|(&i, &(g, _))| (g == group).then_some(i))
            .collect()
    }
    pub fn count(&self, leader: u16) -> usize {
        if self.selected.get(&leader) != Some(&leader) {
            return 0;
        }
        self.selected.values().filter(|&&p| p == leader).count()
    }
    pub fn logical(&self, i: u16) -> Option<u16> {
        if self.config.contains_key(&i) {
            self.selected.get(&i).copied()
        } else {
            Some(i)
        }
    }
    pub fn physical(&self, i: u16, frame: &Frame) -> u16 {
        if !self.config.contains_key(&i) {
            return i;
        }
        let hash = self.balance.hash(frame);
        let members = self.selected.iter().filter(|(_, leader)| **leader == i);
        let n = members.clone().count();
        members.map(|(&j, _)| j).nth(hash % n.max(1)).unwrap_or(i)
    }
    fn enforce_minimum(
        config: &BTreeMap<u16, (u16, Mode)>,
        minimum: &BTreeMap<u16, u16>,
        selected: &mut BTreeMap<u16, u16>,
    ) {
        for (&group, &n) in minimum {
            if selected.keys().filter(|i| config[i].0 == group).count() < usize::from(n) {
                selected.retain(|i, _| config[i].0 != group);
            }
        }
    }
    pub fn invalidate(&mut self, i: u16) {
        self.received.remove(&i);
        self.selected.retain(|&k, l| k != i && *l != i);
        Self::enforce_minimum(&self.config, &self.minimum, &mut self.selected);
    }
    pub fn receive(&mut self, i: u16, f: &Frame, now: Duration) {
        let Some(&(key, mode)) = self.config.get(&i) else {
            return;
        };
        if self.disabled.contains(&key) {
            return;
        }
        if matches!(mode, Mode::Auto | Mode::Desirable) {
            if let Some(ad) = Advertisement::decode(f) {
                let mut peer = Actor::from_identity(ad.local);
                peer.state = 4 | u8::from(ad.desirable) | (u8::from(ad.consistent) << 3);
                self.received
                    .insert(i, (peer, Actor::from_identity(ad.partner), now));
            }
            return;
        }
        let b = &f.payload;
        if f.dst != GROUP
            || !matches!(mode, Mode::Active | Mode::Passive)
            || f.ethertype != EtherType::Other(0x8809)
            || !f.vlans.is_empty()
            || b.len() != 110
            || b[..2] != [1, 1]
            || b[42..44] != [3, 16]
        {
            return;
        }
        if let (Some(a), Some(p)) = (Actor::parse(&b[2..], 1), Actor::parse(&b[22..], 2)) {
            self.received.insert(i, (a, p, now));
        }
    }
    pub fn tick(&mut self, ctx: &mut NetCtx, ports: &[SwitchPort]) -> bool {
        let now = ctx.now().as_duration();
        self.received.retain(|&i, (_, _, at)| {
            now.saturating_sub(*at) < Duration::from_secs(3) && ports[i as usize].is_forwarding()
        });
        let mut groups = BTreeMap::new();
        let mut next = BTreeMap::new();
        let mut advertisements = Vec::new();
        let mut collecting = BTreeMap::new();
        for (&i, &(key, mode)) in &self.config {
            let p = &ports[i as usize];
            if self.disabled.contains(&key) || !p.is_forwarding() || ctx.link_on_port(i).is_none() {
                continue;
            }
            if mode == Mode::On {
                let leader = *collecting.entry(key).or_insert(i);
                let first = &ports[leader as usize];
                if p.mode == first.mode
                    && p.bandwidth_bps == first.bandwidth_bps
                    && ctx.link_bandwidth(i) == ctx.link_bandwidth(leader)
                {
                    next.insert(i, leader);
                }
                continue;
            }
            let active = matches!(mode, Mode::Active | Mode::Desirable);
            let system = ports[0].mac.0;
            let (peer, echo, _) = self.received.get(&i).copied().unwrap_or_default();
            if !active && peer.state & 1 == 0 {
                continue;
            }
            let mut actor = Actor {
                system,
                key,
                port: i + 1,
                state: 6 | u8::from(active),
            };
            if peer.state & 4 != 0
                && peer.system != system
                && peer.port != 0
                && peer.key != 0
                && echo.system == system
                && echo.port == i + 1
                && echo.key == key
            {
                let (leader, remote, remote_key) =
                    *groups.entry(key).or_insert((i, peer.system, peer.key));
                let first = &ports[leader as usize];
                if peer.system == remote
                    && peer.key == remote_key
                    && first.mode == p.mode
                    && first.bandwidth_bps == p.bandwidth_bps
                    && ctx.link_bandwidth(i) == ctx.link_bandwidth(leader)
                {
                    actor.state |= 8;
                    if peer.state & 8 != 0 {
                        // The first candidate may still be waiting for synchronization.
                        next.insert(i, *collecting.entry(key).or_insert(i));
                    }
                }
            }
            if matches!(mode, Mode::Auto | Mode::Desirable) {
                ctx.transmit(
                    i,
                    Advertisement {
                        local: actor.identity(),
                        partner: peer.identity(),
                        desirable: active,
                        consistent: actor.state & 8 != 0,
                    }
                    .frame(p.mac),
                );
                continue;
            }
            advertisements.push((i, actor, peer));
        }
        // Keep synchronization alive below the threshold, but do not
        // advertise collecting or distributing on a suspended bundle.
        Self::enforce_minimum(&self.config, &self.minimum, &mut next);
        for (i, mut actor, peer) in advertisements {
            if next.contains_key(&i) {
                actor.state |= 48;
            }
            let p = &ports[i as usize];
            let mut data = vec![0; 110];
            data[..2].copy_from_slice(&[1, 1]);
            actor.write(&mut data[2..], 1);
            peer.write(&mut data[22..], 2);
            data[42..44].copy_from_slice(&[3, 16]);
            ctx.transmit(i, Frame::new(GROUP, p.mac, EtherType::Other(0x8809), data));
        }
        let changed = next != self.selected;
        self.selected = next;
        changed
    }
}

#[test]
fn distribution_uses_selected_fields_and_falls_back_for_non_ip() {
    let mut c = Channels::default();
    c.config.insert(1, (1, Mode::Active));
    c.selected.extend([(1, 1), (2, 1)]);
    let mut f = Frame::new(
        MacAddr([0; 6]),
        MacAddr([0; 6]),
        EtherType::Ipv4,
        vec![0; 20],
    );
    for (ty, len, version, src) in [
        (EtherType::Ipv4, 20, 0x45, 15),
        (EtherType::Ipv6, 40, 0x60, 23),
    ] {
        f.ethertype = ty;
        f.payload = vec![0; len];
        f.payload[0] = version;
        f.payload[src] = 1;
        for (b, member) in [
            (Balance::SrcIp, 2),
            (Balance::DstIp, 1),
            (Balance::Ip, 2),
            (Balance::Mac, 1),
        ] {
            c.balance = b;
            assert_eq!(c.physical(1, &f), member);
        }
        f.payload[len - 1] = 1;
        c.balance = Balance::Ip;
        assert_eq!(c.physical(1, &f), 1);
        f.payload.clear();
        f.dst.0[5] = 1;
        assert_eq!(c.physical(1, &f), 2);
        f.dst.0[5] = 0;
    }
}
