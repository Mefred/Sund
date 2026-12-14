//! The Layer-2 switching kernel: MAC learning, VLANs, trunking.
//!
//! Behavior summary:
//!
//! * Ingress VLAN classification: tagged frames are accepted on trunk
//!   ports whose allowed list contains the VLAN; untagged frames take the
//!   access VLAN (or the trunk's native VLAN).
//! * Source MAC learning per (VLAN, MAC) with aging (lazy expiry plus a
//!   periodic sweep).
//! * Forwarding: known unicast to the learned port; unknown unicast,
//!   broadcast, and multicast flooded within the VLAN.
//! * Frames are forwarded after a small configurable processing delay
//!   (store-and-forward switch latency), modeled with device timers.
//! * Spanning Tree is not yet implemented; looped topologies will
//!   reproduce the real broadcast storm. Do not connect switches in a
//!   loop until STP lands.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::Duration;

use sund_packet::ethernet::{EtherType, Frame, VlanTag};
use sund_packet::mac::BROADCAST;
use sund_packet::MacAddr;
use sund_sim::device::DeviceTimerId;
use sund_sim::{LogKind, NetCtx};

/// Default MAC address aging time (Cisco default: 300 s).
pub const MAC_AGING_TIME: Duration = Duration::from_secs(300);
/// Typical store-and-forward switch processing delay.
pub const PROCESSING_DELAY: Duration = Duration::from_micros(3);

/// Device timer kind for the switch's deferred forwarding.
pub const TIMER_SWITCH_FORWARD: u16 = 5;
/// Device timer kind for periodic MAC table aging.
pub const TIMER_MAC_AGING: u16 = 6;

/// A switch port's VLAN mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortMode {
    /// Access port carrying one VLAN untagged.
    Access(u16),
    /// Trunk port carrying tagged VLANs with a native VLAN.
    Trunk {
        /// VLAN sent/received untagged.
        native: u16,
        /// VLANs allowed on the trunk.
        allowed: BTreeSet<u16>,
    },
}

impl PortMode {
    /// `true` if this port carries `vlan` (tagged or native).
    pub fn carries(&self, vlan: u16) -> bool {
        match self {
            PortMode::Access(v) => *v == vlan,
            PortMode::Trunk { allowed, .. } => allowed.contains(&vlan),
        }
    }

    /// `true` if frames for `vlan` leave this port untagged.
    pub fn is_native_for(&self, vlan: u16) -> bool {
        match self {
            PortMode::Access(_) => true,
            PortMode::Trunk { native, .. } => *native == vlan,
        }
    }
}

/// One switch port.
#[derive(Clone, Debug)]
pub struct SwitchPort {
    /// Port index (matches the device port index).
    pub index: u16,
    /// IOS name, e.g. `FastEthernet0/1`.
    pub name: String,
    /// Port MAC (used for STP later; frames are forwarded transparently).
    pub mac: MacAddr,
    /// Administrative state.
    pub admin_up: bool,
    /// VLAN mode.
    pub mode: PortMode,
    /// Line rate in bps.
    pub bandwidth_bps: u64,
    /// Description.
    pub description: String,
    /// Traffic counters.
    pub counters: crate::ip_stack::PortCounters,
}

impl SwitchPort {
    /// `true` when the port forwards frames.
    pub fn is_forwarding(&self) -> bool {
        self.admin_up
    }

    /// IOS `switchport` configuration lines for this port.
    pub fn config_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.description.is_empty() {
            lines.push(format!("interface {}", self.name));
            lines.push(format!(" description {}", self.description));
        }
        match &self.mode {
            PortMode::Access(vlan) => {
                if !lines.iter().any(|l| l.starts_with("interface")) {
                    lines.push(format!("interface {}", self.name));
                }
                if *vlan != 1 {
                    lines.push(format!(" switchport access vlan {}", vlan));
                }
            }
            PortMode::Trunk { native, allowed } => {
                if !lines.iter().any(|l| l.starts_with("interface")) {
                    lines.push(format!("interface {}", self.name));
                }
                lines.push(" switchport mode trunk".to_string());
                let list: Vec<String> = allowed.iter().map(|v| v.to_string()).collect();
                if list.join(",") != "1" {
                    lines.push(format!(" switchport trunk allowed vlan {}", list.join(",")));
                }
                if *native != 1 {
                    lines.push(format!(" switchport trunk native vlan {}", native));
                }
            }
        }
        if !self.admin_up {
            if !lines.iter().any(|l| l.starts_with("interface")) {
                lines.push(format!("interface {}", self.name));
            }
            lines.push(" shutdown".to_string());
        }
        lines
    }
}

/// A learned MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacEntry {
    /// Port on which the MAC was learned.
    pub port: u16,
    /// VLAN of the learning.
    pub vlan: u16,
    /// Absolute virtual time of last activity.
    pub last_seen: Duration,
    /// Entry type for `show mac address-table`.
    pub entry_type: &'static str,
}

/// A frame queued for forwarding after the processing delay.
#[derive(Clone, Debug)]
struct PendingForward {
    due: Duration,
    port: u16,
    frame: Frame,
}

/// The Layer-2 kernel.
#[derive(Clone, Debug)]
pub struct SwitchKernel {
    /// Ports in index order.
    pub ports: Vec<SwitchPort>,
    /// VLAN database: id -> name.
    pub vlans: BTreeMap<u16, String>,
    /// Learned MACs: (vlan, mac) -> entry.
    pub mac_table: HashMap<(u16, MacAddr), MacEntry>,
    /// Aging time.
    pub aging_time: Duration,
    /// Store-and-forward processing delay.
    pub processing_delay: Duration,
    /// Frames queued for deferred forwarding.
    pending: VecDeque<PendingForward>,
    /// Whether a forwarding timer is scheduled.
    forward_timer_scheduled: bool,
}

impl SwitchKernel {
    /// Creates a kernel from port descriptions.
    pub fn new(ports: Vec<SwitchPort>) -> Self {
        let mut vlans = BTreeMap::new();
        vlans.insert(1, "default".to_string());
        SwitchKernel {
            ports,
            vlans,
            mac_table: HashMap::new(),
            aging_time: MAC_AGING_TIME,
            processing_delay: PROCESSING_DELAY,
            pending: VecDeque::new(),
            forward_timer_scheduled: false,
        }
    }

    /// Resolves a typed port name to an index (see `naming::resolve_port`).
    pub fn port_by_name(&self, name: &str) -> Option<u16> {
        crate::naming::resolve_port(&self.ports_as_descs(), name)
    }

    fn ports_as_descs(&self) -> Vec<sund_sim::device::PortDesc> {
        self.ports
            .iter()
            .map(|p| sund_sim::device::PortDesc {
                name: p.name.clone(),
                default_bandwidth_bps: p.bandwidth_bps,
                port_type: sund_sim::device::PortType::Ethernet,
            })
            .collect()
    }

    /// Removes expired entries; returns how many were removed.
    pub fn age_out(&mut self, now: Duration) -> usize {
        let before = self.mac_table.len();
        self.mac_table
            .retain(|_, e| e.entry_type == "STATIC" || now - e.last_seen < self.aging_time);
        before - self.mac_table.len()
    }

    /// Processes a frame that arrived on `port`.
    pub fn receive_frame(&mut self, ctx: &mut NetCtx, port: u16, frame: Frame) {
        let now = ctx.now();
        let Some(ingress) = self.ports.get(port as usize).cloned() else {
            return;
        };
        if !ingress.is_forwarding() {
            ctx.log(LogKind::FrameDrop, Some(port), "ingress port not forwarding");
            return;
        }

        // --- Ingress VLAN classification ---
        let ingress_vlan = match frame.outer_vlan() {
            Some(tagged) => match &ingress.mode {
                PortMode::Trunk { allowed, .. } => {
                    if !allowed.contains(&tagged) {
                        ctx.log(
                            LogKind::FrameDrop,
                            Some(port),
                            format!("tagged VLAN {tagged} not allowed on trunk {}", ingress.name),
                        );
                        return;
                    }
                    tagged
                }
                PortMode::Access(_) => {
                    ctx.log(
                        LogKind::FrameDrop,
                        Some(port),
                        format!("tagged frame on access port {}", ingress.name),
                    );
                    return;
                }
            },
            None => match &ingress.mode {
                PortMode::Access(v) => *v,
                PortMode::Trunk { native, .. } => *native,
            },
        };

        // --- Learning ---
        self.learn(ctx, ingress_vlan, frame.src, port, now);

        // --- Forwarding decision ---
        let is_broadcast = frame.dst.is_broadcast();
        let is_multicast = frame.dst.is_multicast();
        let out_ports: Vec<u16> = if is_broadcast || is_multicast {
            self.ports
                .iter()
                .filter(|p| p.index != port && p.is_forwarding() && p.mode.carries(ingress_vlan))
                .map(|p| p.index)
                .collect()
        } else {
            match self.mac_table.get(&(ingress_vlan, frame.dst)).copied() {
                Some(entry) if entry.port != port => {
                    // Lazily expire: entry must still be fresh.
                    if now.as_duration() - entry.last_seen < self.aging_time {
                        vec![entry.port]
                    } else {
                        self.mac_table.remove(&(ingress_vlan, frame.dst));
                        self.ports
                            .iter()
                            .filter(|p| p.index != port && p.is_forwarding() && p.mode.carries(ingress_vlan))
                            .map(|p| p.index)
                            .collect()
                    }
                }
                Some(_) => {
                    // Learned on the ingress port: do not loop back.
                    ctx.log(
                        LogKind::FrameDrop,
                        Some(port),
                        format!(
                            "destination {} learned on ingress port; not forwarding",
                            frame.dst
                        ),
                    );
                    Vec::new()
                }
                None => self
                    .ports
                    .iter()
                    .filter(|p| p.index != port && p.is_forwarding() && p.mode.carries(ingress_vlan))
                    .map(|p| p.index)
                    .collect(),
            }
        };

        if out_ports.is_empty() {
            return;
        }

        let action = if is_broadcast {
            "flood (broadcast)"
        } else if is_multicast {
            "flood (multicast)"
        } else {
            "forward"
        };

        for out in out_ports {
            let out_port = &self.ports[out as usize];
            let mut out_frame = frame.clone();
            match (&out_port.mode, &ingress.mode) {
                // Trunk -> trunk: retag if needed (cross-VLAN relay does
                // not happen here since we forward within one VLAN).
                (PortMode::Trunk { .. }, _) => {
                    if out_frame.vlans.is_empty() {
                        out_frame.vlans.push(VlanTag::new(ingress_vlan));
                    }
                }
                (PortMode::Access(_), _) => {
                    out_frame.vlans.clear();
                }
            }
            let summary = frame.summary();
            self.enqueue_forward(ctx, out, out_frame);
            let _ = action;
            let _ = summary;
        }
    }

    fn learn(
        &mut self,
        ctx: &mut NetCtx,
        vlan: u16,
        src: MacAddr,
        port: u16,
        now: sund_core::SimTime,
    ) {
        if src.is_broadcast() || src.is_multicast() || !src.is_unicast() {
            return;
        }
        let key = (vlan, src);
        let fresh = MacEntry {
            port,
            vlan,
            last_seen: now.as_duration(),
            entry_type: "DYNAMIC",
        };
        match self.mac_table.get(&key) {
            Some(old) if old.port == port => {
                self.mac_table.insert(key, fresh);
            }
            Some(old) => {
                ctx.log(
                    LogKind::MacLearn,
                    Some(port),
                    format!(
                        "{} moved from {} to {} (vlan {})",
                        src, self.ports[old.port as usize].name, self.ports[port as usize].name, vlan
                    ),
                );
                self.mac_table.insert(key, fresh);
            }
            None => {
                self.mac_table.insert(key, fresh);
                ctx.log(
                    LogKind::MacLearn,
                    Some(port),
                    format!(
                        "learned {} on {} (vlan {})",
                        src, self.ports[port as usize].name, vlan
                    ),
                );
            }
        }
    }

    /// Queues a frame for forwarding after the processing delay and makes
    /// sure a timer is scheduled.
    fn enqueue_forward(&mut self, ctx: &mut NetCtx, port: u16, frame: Frame) {
        let due = ctx.now().as_duration() + self.processing_delay;
        self.pending.push_back(PendingForward { due, port, frame });
        if !self.forward_timer_scheduled {
            self.forward_timer_scheduled = true;
            ctx.schedule_timer(
                self.processing_delay,
                DeviceTimerId::new(TIMER_SWITCH_FORWARD, 0),
            );
        }
    }

    /// Handles the forwarding timer: transmits everything due.
    pub fn forward_tick(&mut self, ctx: &mut NetCtx) {
        let now = ctx.now().as_duration();
        let due: Vec<PendingForward> = {
            let mut due = Vec::new();
            while let Some(pf) = self.pending.front() {
                if pf.due <= now {
                    due.push(self.pending.pop_front().unwrap());
                } else {
                    break;
                }
            }
            due
        };
        for pf in due {
            let port_up = self
                .ports
                .get(pf.port as usize)
                .map(|p| p.is_forwarding())
                .unwrap_or(false);
            if port_up {
                if let Some(p) = self.ports.get_mut(pf.port as usize) {
                    p.counters.packets_out += 1;
                    p.counters.bytes_out += pf.frame.wire_len() as u64;
                }
                ctx.transmit(pf.port, pf.frame);
            } else {
                ctx.log(
                    LogKind::FrameDrop,
                    Some(pf.port),
                    "egress port went down during switch processing",
                );
            }
        }
        // Schedule the next batch if frames remain.
        if let Some(next) = self.pending.front() {
            let delay = next.due.saturating_sub(now);
            ctx.schedule_timer(delay, DeviceTimerId::new(TIMER_SWITCH_FORWARD, 0));
            self.forward_timer_scheduled = true;
        } else {
            self.forward_timer_scheduled = false;
        }
    }

    /// Handles the aging timer.
    pub fn aging_tick(&mut self, ctx: &mut NetCtx) {
        let removed = self.age_out(ctx.now().as_duration());
        if removed > 0 {
            ctx.log(LogKind::MacLearn, None, format!("aged out {removed} MAC entries"));
        }
        ctx.schedule_timer(self.aging_time, DeviceTimerId::new(TIMER_MAC_AGING, 0));
    }

    /// Kicks off the periodic aging sweep (called at device start).
    pub fn start_aging(&mut self, ctx: &mut NetCtx) {
        ctx.schedule_timer(self.aging_time, DeviceTimerId::new(TIMER_MAC_AGING, 0));
    }

    /// Floods to all ports carrying `vlan` (used for unknown unicast and
    /// broadcast from device-level helpers).
    pub fn flood_ports(&self, vlan: u16, except: u16) -> Vec<u16> {
        self.ports
            .iter()
            .filter(|p| p.index != except && p.is_forwarding() && p.mode.carries(vlan))
            .map(|p| p.index)
            .collect()
    }

    /// The MAC table entries sorted for display.
    pub fn mac_table_sorted(&self) -> Vec<((u16, MacAddr), MacEntry)> {
        let mut v: Vec<((u16, MacAddr), MacEntry)> =
            self.mac_table.iter().map(|(k, e)| (*k, *e)).collect();
        v.sort_by_key(|((vlan, mac), _)| (*vlan, *mac));
        v
    }

    /// Builds a frame for `dst` from this switch (source = port MAC).
    pub fn originate_frame(
        &self,
        port: u16,
        dst: MacAddr,
        ethertype: EtherType,
        payload: Vec<u8>,
    ) -> Option<Frame> {
        let p = self.ports.get(port as usize)?;
        Some(Frame::new(dst, p.mac, ethertype, payload))
    }

    /// Access to `BROADCAST` for callers.
    pub const BROADCAST: MacAddr = BROADCAST;
}
