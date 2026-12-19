//! Common spanning tree for point-to-point bridge links.
//! Both ends send periodic configuration BPDUs. A silent peer is blocked.
use crate::SwitchPort;
use std::{collections::BTreeMap, time::Duration};
use sund_packet::{EtherType, Frame, MacAddr};
use sund_sim::{LogKind, NetCtx, device::DeviceTimerId};

pub const GROUP: MacAddr = MacAddr([1, 0x80, 0xc2, 0, 0, 0]);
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
        if frame.ethertype != EtherType::Other(38)
            || !frame.vlans.is_empty()
            || b[..7] != [0x42, 0x42, 3, 0, 0, 0, 0]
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
    peer: Option<(Vector, u16, Duration)>,
}
#[derive(Clone, Debug)]
pub struct Tree {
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
    pub fn id(&self, mac: MacAddr) -> u64 {
        let mut bytes = [0; 8];
        bytes[..2].copy_from_slice(&self.priority.to_be_bytes());
        bytes[2..].copy_from_slice(&mac.0);
        u64::from_be_bytes(bytes)
    }
    pub fn reset(&mut self) {
        for p in self.ports.values_mut() {
            *p = Segment {
                cost: p.automatic_cost,
                automatic_cost: p.automatic_cost,
                ..Default::default()
            };
        }
        self.priority = 32768;
        self.root = None;
        self.cost = 0;
        self.hello = Duration::ZERO;
    }
    pub fn change(&mut self, ctx: &mut NetCtx, port: u16, connected: bool) {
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
    pub fn tick(&mut self, ctx: &mut NetCtx, ports: &[SwitchPort]) -> bool {
        self.pending = !self.ports.is_empty();
        if !self.pending {
            return false;
        }
        ctx.schedule_timer(Duration::from_secs(1), DeviceTimerId::new(TICK, 0));
        let now = ctx.now().as_duration();
        let id = self.id(ports[0].mac);
        let mut best = (id, 0, id, 0, 0);
        let mut age = 0;
        for (&i, p) in &mut self.ports {
            p.cost = ports[i as usize].path_cost.unwrap_or(p.automatic_cost);
            let Some((v, msg_age, received)) = p.peer else {
                continue;
            };
            let next = u64::from(msg_age) + now.saturating_sub(received).as_secs() + 1;
            if !ports[i as usize].is_forwarding() || next >= u64::from(MAX_AGE) {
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
            if matches!(role, Role::Disabled | Role::Alternate) {
                p.state = State::Blocking;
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
                if !port.is_forwarding() {
                    continue;
                }
                if notify && p.role == Role::Root {
                    ctx.transmit(
                        i,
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
                ctx.transmit(i, frame);
            }
            self.notify = false;
            self.announce = false;
        }
        flush
    }
}
