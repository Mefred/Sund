//! Common spanning tree for point-to-point bridge links.
//! Both ends send periodic configuration BPDUs. A silent peer is blocked.
use crate::SwitchPort;
use std::{collections::BTreeMap, time::Duration};
use sund_packet::{EtherType, Frame, MacAddr};
use sund_sim::{LogKind, NetCtx, device::DeviceTimerId};

pub const GROUP: MacAddr = MacAddr([1, 0x80, 0xc2, 0, 0, 0]);
pub const PV_GROUP: MacAddr = MacAddr([1, 0, 12, 204, 204, 205]);
const SNAP: [u8; 8] = [170, 170, 3, 0, 0, 12, 1, 11];
const PROPOSAL: u8 = 2;
const AGREEMENT: u8 = 64;
pub const TICK: u16 = 7;
const MAX_AGE: u16 = 20;
const DELAY: u64 = 15;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Blocking,
    Listening,
    Learning,
    Forwarding,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
    #[default]
    Disabled,
    Root,
    Designated,
    Alternate,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Vector {
    root: u64,
    cost: u32,
    bridge: u64,
    port: u16,
}
impl Vector {
    fn frame(self, src: MacAddr, age: u16) -> Frame {
        // 802.3 length, LLC, protocol/version/type/flags, priority vector and timers.
        let mut data = vec![0x42, 0x42, 3, 0, 0, 0, 0, 0];
        data.extend(self.root.to_be_bytes());
        data.extend(self.cost.to_be_bytes());
        data.extend(self.bridge.to_be_bytes());
        data.extend(self.port.to_be_bytes());
        for t in [age, MAX_AGE, 2, DELAY as u16] {
            data.extend((t * 256).to_be_bytes())
        }
        Frame::new(GROUP, src, EtherType::Other(38), data)
    }
    fn parse(frame: &Frame) -> Option<(Self, u16)> {
        let b = frame.payload.get(..38)?;
        let rapid = b[5..7] == [2, 2];
        if (if rapid {
            frame.ethertype != EtherType::Other(39) || frame.payload.get(38) != Some(&0)
        } else {
            frame.ethertype != EtherType::Other(38) || b[5..7] != [0, 0]
        }) || !frame.vlans.is_empty()
            || b[..5] != [0x42, 0x42, 3, 0, 0]
            || b[32..] != [20, 0, 2, 0, 15, 0]
        {
            return None;
        }
        let age = u16::from_be_bytes([b[30], b[31]]) / 256;
        let v = Self {
            root: u64::from_be_bytes(b[8..16].try_into().ok()?),
            cost: u32::from_be_bytes(b[16..20].try_into().ok()?),
            bridge: u64::from_be_bytes(b[20..28].try_into().ok()?),
            port: u16::from_be_bytes([b[28], b[29]]),
        };
        (age < MAX_AGE && v.root <= v.bridge).then_some((v, age))
    }
}
#[derive(Clone, Debug, Default)]
pub struct Segment {
    pub state: State,
    pub role: Role,
    pub cost: u32,
    automatic_cost: u32,
    since: Duration,
    rapid_peer: bool,
    flags: u8,
    proposed: bool,
    agreed: bool,
    peer: Option<(Vector, u16, Duration)>,
}
#[derive(Clone, Debug)]
pub struct Tree {
    pub rapid: bool,
    pub vlan: u16,
    pub instances: BTreeMap<u16, Tree>,
    pub priorities: BTreeMap<u16, u16>,
    pub priority: u16,
    pub ports: BTreeMap<u16, Segment>,
    pub root: Option<u64>,
    pub cost: u32,
    notify: bool,
    announce: bool,
    pending: bool,
    hello: Duration,
}
impl Default for Tree {
    fn default() -> Self {
        Self {
            rapid: false,
            vlan: 0,
            instances: BTreeMap::new(),
            priorities: BTreeMap::new(),
            priority: 32768,
            ports: BTreeMap::new(),
            root: None,
            cost: 0,
            notify: false,
            announce: false,
            pending: false,
            hello: Duration::ZERO,
        }
    }
}
impl Tree {
    pub fn effective_priority(&self) -> u16 {
        self.priorities
            .get(&self.vlan)
            .copied()
            .unwrap_or(self.priority)
            | self.vlan
    }
    pub fn id(&self, mac: MacAddr) -> u64 {
        let mut bytes = [0; 8];
        bytes[..2].copy_from_slice(&self.effective_priority().to_be_bytes());
        bytes[2..].copy_from_slice(&mac.0);
        u64::from_be_bytes(bytes)
    }
    pub fn mode(&self) -> &'static str {
        match (self.vlan != 0, self.rapid) {
            (true, true) => "rapid-pvst",
            (true, false) => "pvst",
            (false, true) => "rstp",
            _ => "stp",
        }
    }
    pub fn set_mode(&mut self, rapid: bool, per_vlan: bool) {
        if (self.rapid, self.vlan != 0) == (rapid, per_vlan) {
            return;
        }
        let priority = self.priority;
        self.reset();
        self.priority = priority;
        self.vlan = u16::from(per_vlan);
        self.rapid = rapid;
    }
    pub fn instance(&self, vlan: u16) -> Option<&Tree> {
        if self.vlan == 0 || self.vlan == vlan {
            Some(self)
        } else {
            self.instances.get(&vlan)
        }
    }
    pub fn allows(&self, port: u16, vlan: u16, learn: bool) -> bool {
        !self.ports.contains_key(&port)
            || self.instance(vlan).is_some_and(|t| {
                t.ports.contains_key(&port)
                    && if learn {
                        t.learning(port)
                    } else {
                        t.forwarding(port)
                    }
            })
    }
    pub fn reset(&mut self) {
        for p in self.ports.values_mut() {
            *p = Segment {
                cost: p.automatic_cost,
                automatic_cost: p.automatic_cost,
                ..Default::default()
            };
        }
        self.instances.clear();
        self.priorities.clear();
        self.vlan = 0;
        self.rapid = false;
        self.priority = 32768;
        self.root = None;
        self.cost = 0;
        self.hello = Duration::ZERO;
    }
    pub fn change(&mut self, ctx: &mut NetCtx, port: u16, connected: bool) {
        for t in self.instances.values_mut() {
            t.ports.remove(&port);
        }
        if connected {
            let cost = match ctx.link_bandwidth(port).unwrap_or(0) {
                10_000_000_000.. => 2,
                1_000_000_000.. => 4,
                100_000_000.. => 19,
                _ => 100,
            };
            self.ports.insert(
                port,
                Segment {
                    cost,
                    automatic_cost: cost,
                    ..Default::default()
                },
            );
            if !self.pending {
                ctx.schedule_timer(Duration::ZERO, DeviceTimerId::new(TICK, 0));
                self.pending = true;
            }
        } else {
            self.ports.remove(&port);
            if self.ports.is_empty() {
                self.root = None;
                self.cost = 0;
            }
        }
        self.notify = true;
        self.hello = Duration::ZERO;
    }
    pub fn invalidate(&mut self, port: u16) {
        for t in self.instances.values_mut() {
            t.invalidate(port);
        }
        if let Some(p) = self.ports.get_mut(&port) {
            self.notify = true;
            *p = Segment {
                cost: p.cost,
                automatic_cost: p.automatic_cost,
                ..Default::default()
            };
        }
    }
    pub fn forwarding(&self, port: u16) -> bool {
        self.ports
            .get(&port)
            .is_none_or(|p| p.state == State::Forwarding)
    }
    pub fn learning(&self, port: u16) -> bool {
        self.ports
            .get(&port)
            .is_none_or(|p| matches!(p.state, State::Learning | State::Forwarding))
    }
    // PVST frames carry an originating VLAN even when the native tag is absent.
    fn send(&self, ctx: &mut NetCtx, port: &SwitchPort, mut frame: Frame) {
        if self.vlan != 0 {
            frame.dst = PV_GROUP;
            frame.payload.splice(..3, SNAP);
            frame.payload.extend([0, 0, 0, 0, 2]);
            frame.payload.extend(self.vlan.to_be_bytes());
            frame.ethertype = EtherType::Other(frame.payload.len() as u16);
            if !port.mode.is_native_for(self.vlan) {
                frame.vlans.push(sund_packet::VlanTag::new(self.vlan));
            }
        }
        ctx.transmit(port.index, frame);
    }
    pub fn dispatch(&mut self, ctx: &mut NetCtx, port: &SwitchPort, mut frame: Frame) -> bool {
        if self.vlan == 0 {
            return frame.dst == GROUP && self.receive(ctx, port.index, &frame);
        }
        let n = frame.payload.len();
        if frame.dst != PV_GROUP
            || !matches!(n, 19 | 50 | 51)
            || frame.ethertype != EtherType::Other(n as u16)
            || !frame.payload.starts_with(&SNAP)
            || frame.payload[n - 7..n - 2] != [0, 0, 0, 0, 2]
        {
            return false;
        }
        let vlan = u16::from_be_bytes([frame.payload[n - 2], frame.payload[n - 1]]);
        if !port.mode.carries(vlan)
            || frame.vlans.len() > 1
            || frame.outer_vlan() != (!port.mode.is_native_for(vlan)).then_some(vlan)
        {
            return false;
        }
        frame.payload.truncate(n - 7);
        frame.payload.splice(..8, [66, 66, 3]);
        frame.ethertype = EtherType::Other((n - 12) as u16);
        frame.vlans.clear();
        if vlan == 1 {
            self.receive(ctx, port.index, &frame)
        } else {
            self.instances
                .get_mut(&vlan)
                .is_some_and(|t| t.receive(ctx, port.index, &frame))
        }
    }
    pub fn receive(&mut self, ctx: &mut NetCtx, port: u16, frame: &Frame) -> bool {
        let Some(p) = self.ports.get_mut(&port) else {
            return false;
        };
        if frame.ethertype == EtherType::Other(7)
            && frame.payload.starts_with(&[66, 66, 3, 0, 0, 0, 128])
            && p.role == Role::Designated
        {
            self.notify = true;
            return true;
        }
        if let Some((v, age)) = Vector::parse(frame) {
            p.rapid_peer = frame.payload[5] == 2;
            p.flags = frame.payload[7];
            p.peer = Some((v, age, ctx.now().as_duration()));
            if frame.payload[7] & 1 != 0 && p.role == Role::Root {
                self.announce = true;
                return true;
            }
        }
        false
    }
    /// Compare received vectors after adding local ingress cost. Break exact ties
    /// with the local port ID so parallel links give reproducible elections.
    pub fn tick(
        &mut self,
        ctx: &mut NetCtx,
        ports: &[SwitchPort],
        vlans: &BTreeMap<u16, String>,
        channels: &crate::lacp::Channels,
    ) -> bool {
        self.pending = !self.ports.is_empty();
        if !self.pending {
            return false;
        }
        ctx.schedule_timer(Duration::from_secs(1), DeviceTimerId::new(TICK, 0));
        let mut changed = false;
        if self.vlan != 0 {
            self.instances.retain(|v, _| vlans.contains_key(v));
            for &v in vlans.keys().filter(|&&v| v > 1) {
                let t = self.instances.entry(v).or_insert_with(|| Tree {
                    vlan: v,
                    rapid: self.rapid,
                    ..Default::default()
                });
                t.priority = self.priorities.get(&v).copied().unwrap_or(self.priority);
                for (&i, p) in &self.ports {
                    t.ports.entry(i).or_insert_with(|| Segment {
                        automatic_cost: p.automatic_cost,
                        ..Default::default()
                    });
                }
                changed |= t.elect(ctx, ports, channels);
            }
        }
        self.elect(ctx, ports, channels) || changed
    }
    fn active(&self, p: &SwitchPort) -> bool {
        p.is_forwarding() && (self.vlan == 0 || p.mode.carries(self.vlan))
    }
    fn elect(
        &mut self,
        ctx: &mut NetCtx,
        ports: &[SwitchPort],
        channels: &crate::lacp::Channels,
    ) -> bool {
        let now = ctx.now().as_duration();
        let id = self.id(ports[0].mac);
        let mut best = (id, 0, id, 0, 0);
        let mut age = 0;
        for (&i, p) in &mut self.ports {
            p.cost = ports[i as usize].path_cost.unwrap_or_else(|| {
                let n = channels.count(i);
                if n < 2 {
                    return p.automatic_cost;
                }
                let rate = ctx
                    .link_bandwidth(i)
                    .unwrap_or(0)
                    .min(ports[i as usize].bandwidth_bps);
                match rate.saturating_mul(n as u64) {
                    10_000_000_000.. => 2,
                    2_000_000_000.. => 3,
                    1_000_000_000.. => 4,
                    400_000_000.. => 8,
                    200_000_000.. => 12,
                    _ => p.automatic_cost,
                }
            });
            let Some((v, msg_age, received)) = p.peer else {
                continue;
            };
            let next = u64::from(msg_age) + now.saturating_sub(received).as_secs() + 1;
            if channels.logical(i) != Some(i)
                || !ports[i as usize].is_forwarding()
                || (self.vlan != 0 && !ports[i as usize].mode.carries(self.vlan))
                || (self.rapid
                    && p.rapid_peer
                    && now.saturating_sub(received) >= Duration::from_secs(6))
                || next >= u64::from(MAX_AGE)
            {
                p.peer = None;
                continue;
            }
            let path = (v.root, v.cost.saturating_add(p.cost), v.bridge, v.port, i);
            if path < best {
                best = path;
                age = next as u16;
            }
        }
        let (root, cost, _, _, root_port) = best;
        let changed = self.root != Some(root) || self.cost != cost;
        // Synchronize downstream designated ports before agreeing to a new upstream.
        let sync = self.rapid
            && root != id
            && self
                .ports
                .get(&root_port)
                .is_some_and(|p| p.rapid_peer && (changed || p.role != Role::Root));
        self.root = Some(root);
        self.cost = cost;
        let send = changed || now >= self.hello;
        let mut flush = changed;
        for (&i, p) in &mut self.ports {
            let port = &ports[i as usize];
            let ours = Vector {
                root,
                cost,
                bridge: id,
                port: 0x8000 | (i + 1),
            };

            let role = match p.peer {
                None => Role::Disabled,
                Some(_) if root != id && root_port == i => Role::Root,
                Some((v, ..)) if ours < v => Role::Designated,
                _ => Role::Alternate,
            };
            let old = (p.role, p.state);
            if role != old.0 || changed || sync {
                p.agreed = false;
                p.proposed = false;
                if self.rapid && p.rapid_peer {
                    p.state = State::Blocking;
                }
            }
            if self.rapid && p.rapid_peer {
                if role == Role::Root && sync && p.flags & 44 == 44 {
                    p.agreed = true;
                }
                if matches!(role, Role::Root | Role::Alternate)
                    && p.flags & PROPOSAL != 0
                    && p.flags & 12 == 12
                {
                    p.agreed = true;
                }
                if role == Role::Designated
                    && p.proposed
                    && p.flags & AGREEMENT != 0
                    && matches!(p.flags & 12, 4 | 8)
                    && p.peer.is_some_and(|(v, ..)| v.root == root && ours < v)
                {
                    p.agreed = true;
                }
            }
            if matches!(role, Role::Disabled | Role::Alternate) {
                p.state = State::Blocking;
            } else if self.rapid && p.rapid_peer {
                p.state = if p.agreed {
                    State::Forwarding
                } else {
                    State::Blocking
                };
                p.proposed = role == Role::Designated && !p.agreed;
            } else if p.state == State::Blocking {
                p.state = State::Listening;
                p.since = now;
            } else if now.saturating_sub(p.since) >= Duration::from_secs(DELAY) {
                p.state = match p.state {
                    State::Listening => State::Learning,
                    _ => State::Forwarding,
                };
                p.since = now;
            }
            p.role = role;
            if old != (role, p.state) {
                flush = true;
                ctx.log(
                    LogKind::Info,
                    Some(i),
                    format!(
                        "STP {} {role:?} {:?} root {root:016x} cost {cost}",
                        port.name, p.state
                    ),
                );
            }
        }
        // Send topology change notifications toward the root. Only the root
        // originates TC flags, relayed downstream via the selected tree.
        if send || flush || self.notify || self.announce {
            self.hello = now + Duration::from_secs(2);
            let notify = flush || self.notify;
            for (&i, p) in &self.ports {
                let port = &ports[i as usize];
                if channels.logical(i) != Some(i) || !self.active(port) {
                    continue;
                }
                if notify && p.role == Role::Root {
                    self.send(
                        ctx,
                        port,
                        Frame::new(
                            GROUP,
                            port.mac,
                            EtherType::Other(7),
                            vec![66, 66, 3, 0, 0, 0, 128],
                        ),
                    );
                }
                let mut frame = Vector {
                    root,
                    cost,
                    bridge: id,
                    port: 0x8000 | (i + 1),
                }
                .frame(port.mac, age);
                if p.role == Role::Designated && (self.announce || (root == id && notify)) {
                    frame.payload[7] = 1;
                }
                if self.rapid {
                    frame.ethertype = EtherType::Other(39);
                    frame.payload[5..7].copy_from_slice(&[2, 2]);
                    frame.payload.push(0);
                    frame.payload[7] |= match p.role {
                        Role::Root => 8 | if p.agreed { AGREEMENT } else { 0 },
                        Role::Designated => 12 | if p.proposed { PROPOSAL } else { 0 },
                        Role::Alternate => 4 | if p.agreed { AGREEMENT } else { 0 },
                        _ => 0,
                    } | if p.state == State::Forwarding { 48 } else { 0 };
                }
                self.send(ctx, port, frame);
            }
            self.notify = false;
            self.announce = false;
        }
        flush
    }
}
