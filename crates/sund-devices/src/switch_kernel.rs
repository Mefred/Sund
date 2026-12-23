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
//! * A common spanning tree gates learning and forwarding across VLANs.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::time::Duration;

use sund_packet::MacAddr;
use sund_packet::ethernet::{EtherType, Frame, VlanTag};
use sund_packet::mac::BROADCAST;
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

/// Secure access-port policy and live authorization state.
#[derive(Clone, Debug)]
pub struct PortSecurity {
    pub maximum: u16,
    pub action: crate::secure::Action,
    pub sticky: bool,
    pub minutes: u16,
    pub inactivity: bool,
    pub pending: Option<Duration>,
    pub learned: BTreeMap<MacAddr, crate::secure::Address>,
    pub violations: u64,
    pub disabled: bool,
}
impl Default for PortSecurity {
    fn default() -> Self {
        Self {
            maximum: 1,
            action: Default::default(),
            sticky: false,
            minutes: 0,
            inactivity: false,
            pending: None,
            learned: BTreeMap::new(),
            violations: 0,
            disabled: false,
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
    /// Port MAC (used for STP; frames are forwarded transparently).
    pub mac: MacAddr,
    /// Administrative state.
    pub admin_up: bool,
    /// VLAN mode.
    pub mode: PortMode,
    /// Line rate in bps.
    pub bandwidth_bps: u64,
    /// Description.
    pub description: String,
    pub monitor: bool,
    pub routed: bool,
    pub dtp: crate::vlan_control::Negotiation,
    pub voice: Option<u16>,
    pub tunnel: bool,
    pub qinq: bool,
    pub policy: crate::stp::Policy,
    pub bpdu_disabled: Option<Duration>,
    pub storm: Option<Box<crate::inspection::Storm>>,
    pub security: Option<PortSecurity>,
    pub path_cost: Option<u32>,
    /// Traffic counters.
    pub counters: crate::ip_stack::PortCounters,
}

impl SwitchPort {
    /// `true` when the port forwards frames.
    pub fn is_forwarding(&self) -> bool {
        !self.monitor
            && self.admin_up
            && self.bpdu_disabled.is_none()
            && !self.storm.as_ref().is_some_and(|s| s.disabled)
            && !self.security.as_ref().is_some_and(|s| s.disabled)
    }

    /// IOS `switchport` configuration lines for this port.
    pub fn config_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.description.is_empty() {
            lines.push(format!("interface {}", self.name));
            lines.push(format!(" description {}", self.description));
        }
        if self.routed {
            if lines.is_empty() {
                lines.push(format!("interface {}", self.name));
            }
            lines.push(" no switchport".into());
            if !self.admin_up {
                lines.push(" shutdown".into());
            }
            return lines;
        }
        if let Some(mode) = self.dtp.dynamic {
            if lines.is_empty() {
                lines.push(format!("interface {}", self.name));
            }
            if self.dtp.access != 1 {
                lines.push(format!(" switchport access vlan {}", self.dtp.access));
            }
            lines.push(format!(" switchport mode dynamic {}", mode.name()));
        } else {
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
                    if allowed.is_empty() {
                        lines.push(" switchport trunk allowed vlan none".into())
                    } else if allowed.len() != 4094 {
                        lines.push(format!(" switchport trunk allowed vlan {}", list.join(",")));
                    }
                    if *native != 1 {
                        lines.push(format!(" switchport trunk native vlan {}", native));
                    }
                }
            }
        }
        if self.dtp.silent {
            lines.push(" switchport nonegotiate".into());
        }
        if self.tunnel {
            lines.push(" switchport mode dot1q-tunnel".into());
        }
        if self.qinq {
            lines.push(" switchport trunk qinq".into());
        }
        if let Some(v) = self.voice {
            lines.push(format!(" switchport voice vlan {v}"));
        }
        self.policy.config(&mut lines);
        if let Some(s) = &self.storm {
            s.config(&mut lines);
        }
        if let Some(cost) = self.path_cost {
            lines.push(format!(" spanning-tree cost {cost}"));
        }
        if let Some(sec) = &self.security {
            lines.push(" switchport port-security".into());
            if sec.maximum != 1 {
                lines.push(format!(" switchport port-security maximum {}", sec.maximum))
            }
            sec.config(&mut lines);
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
    vlan: u16,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Span {
    pub source: Option<u16>,
    pub dest: Option<u16>,
    pub tx: bool,
    pub rx: bool,
}
impl Span {
    pub fn direction(&self) -> &'static str {
        match (self.rx, self.tx) {
            (true, true) => "both",
            (true, false) => "rx",
            _ => "tx",
        }
    }
    pub fn active(&self, ports: &[SwitchPort]) -> bool {
        self.source
            .is_some_and(|i| ports[i as usize].is_forwarding())
            && self.dest.is_some_and(|i| ports[i as usize].admin_up)
    }
}
/// The Layer-2 kernel.
#[derive(Clone, Debug)]
pub struct SwitchKernel {
    pub multicast: crate::multicast::Listeners,
    pub span: Span,
    pub svis: Option<Box<crate::svi::Svis>>,
    pub channels: crate::lacp::Channels,
    pub snooping: crate::snooping::Snooping,
    pub vtp: crate::vlan_control::Database,
    pub bpdu_recovery: bool,
    pub recovery_interval: u32,
    pub tree: crate::stp::Tree,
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
            multicast: Default::default(),
            span: Default::default(),
            vtp: Default::default(),
            bpdu_recovery: false,
            recovery_interval: 300,
            svis: None,
            channels: Default::default(),
            snooping: Default::default(),
            tree: Default::default(),
            ports,
            vlans,
            mac_table: HashMap::new(),
            aging_time: MAC_AGING_TIME,
            processing_delay: PROCESSING_DELAY,
            pending: VecDeque::new(),
            forward_timer_scheduled: false,
        }
    }

    pub fn flush_tree_changes(&mut self) {
        let tree = &self.tree;
        // Every MST instance depends on the common tree at a region boundary.
        let changed = |v| (tree.mst && tree.flush) || tree.instance(v).is_none_or(|t| t.flush);
        self.mac_table
            .retain(|(v, _), e| e.entry_type != "DYNAMIC" || !changed(*v));
        self.pending.retain(|p| !changed(p.vlan));
        self.tree.flush = false;
        for t in self.tree.instances.values_mut() {
            t.flush = false;
        }
    }
    pub fn topology_change(&mut self) {
        self.mac_table.retain(|_, v| v.entry_type != "DYNAMIC");
        self.pending.clear();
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
            .retain(|_, e| e.entry_type != "DYNAMIC" || now - e.last_seen < self.aging_time);
        before - self.mac_table.len()
    }

    /// Processes a frame that arrived on `port`.
    pub fn receive_frame(&mut self, ctx: &mut NetCtx, port: u16, mut frame: Frame) {
        let now = ctx.now();
        let Some(ingress) = self.ports.get_mut(port as usize) else {
            return;
        };
        if !ingress.is_forwarding() {
            ctx.log(
                LogKind::FrameDrop,
                Some(port),
                "ingress port not forwarding",
            );
            return;
        }

        if let Some(msg) = sund_packet::vlan::Message::parse(&frame) {
            if !ingress.routed {
                self.control_rx(ctx, port, &frame, msg);
            }
            return;
        }
        if frame.dst == crate::lacp::GROUP || frame.dst == sund_packet::pagp::GROUP {
            self.channels.receive(port, &frame, now.as_duration());
            return;
        }
        let Some(logical) = self.channels.logical(port) else {
            return;
        };
        if ingress.routed {
            self.routed_rx(ctx, port, frame);
            return;
        }
        if matches!(frame.dst, crate::stp::GROUP | crate::stp::PV_GROUP) {
            self.bpdu(ctx, port, logical, frame);
            return;
        }

        // --- Ingress VLAN classification ---
        let ingress_vlan = if ingress.tunnel {
            let PortMode::Access(service) = ingress.mode else {
                return;
            };
            if frame.vlans.len() > 1 {
                return;
            }
            frame.vlans.insert(0, VlanTag::new(service));
            service
        } else {
            match frame.outer_vlan() {
                Some(v) if ingress.voice == Some(v) => v,
                Some(tagged) => match &ingress.mode {
                    PortMode::Trunk { allowed, .. } => {
                        if !allowed.contains(&tagged) {
                            ctx.log(
                                LogKind::FrameDrop,
                                Some(port),
                                format!(
                                    "tagged VLAN {tagged} not allowed on trunk {}",
                                    ingress.name
                                ),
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
            }
        };

        if !self.tree.allows(logical, ingress_vlan, true) {
            return;
        }
        if !ingress.carries(ingress_vlan)
            || !self.vlans.contains_key(&ingress_vlan)
            || frame.vlans.len() > if ingress.tunnel || ingress.qinq { 2 } else { 1 }
        {
            ctx.log(
                LogKind::FrameDrop,
                Some(port),
                "inactive, disallowed or stacked VLAN",
            );
            return;
        }
        if !frame.src.is_unicast() || frame.src.0 == [0; 6] {
            ctx.log(LogKind::FrameDrop, Some(port), "invalid source MAC");
            return;
        }
        if let Some(storm) = &mut ingress.storm {
            let known = self
                .mac_table
                .get(&(ingress_vlan, frame.dst))
                .is_some_and(|e| {
                    e.entry_type != "DYNAMIC"
                        || now.as_duration().saturating_sub(e.last_seen) < self.aging_time
                });
            if !storm.admit(&frame, known, now.as_duration()) {
                if storm.disabled {
                    self.mac_table
                        .retain(|_, e| e.port != port || e.entry_type != "DYNAMIC");
                    self.snooping.forget(port);
                    self.tree.invalidate(port);
                    self.channels.invalidate(port);
                }
                ctx.log(
                    LogKind::FrameDrop,
                    Some(port),
                    if storm.disabled {
                        "storm-control err-disabled"
                    } else {
                        "storm-control rate exceeded"
                    },
                );
                return;
            }
        }
        if let Err(reason) =
            self.snooping
                .validate_source(&frame, port, ingress_vlan, now.as_duration())
        {
            *self.snooping.guard.counters.entry(reason).or_default() += 1;
            ctx.log(
                LogKind::FrameDrop,
                Some(port),
                format!("VLAN {ingress_vlan} {reason}"),
            );
            return;
        }
        use crate::secure::{Action, Address, Kind};
        let conflict = self
            .mac_table
            .get(&(ingress_vlan, frame.src))
            .is_some_and(|e| e.port != logical && e.entry_type != "DYNAMIC");
        if let Some(sec) = &mut ingress.security {
            if conflict
                || (!sec.learned.contains_key(&frame.src)
                    && sec.learned.len() >= sec.maximum as usize)
            {
                if sec.action != Action::Protect {
                    sec.violations += 1;
                }
                sec.disabled = sec.action == Action::Shutdown;
                if sec.disabled {
                    self.mac_table
                        .retain(|_, e| e.port != port || e.entry_type != "DYNAMIC");
                }
                ctx.log(
                    LogKind::FrameDrop,
                    Some(port),
                    format!(
                        "port-security violation from {} ({})",
                        frame.src,
                        if sec.disabled {
                            "err-disabled"
                        } else {
                            sec.action.name()
                        }
                    ),
                );
                return;
            }
        } else if conflict {
            ctx.log(
                LogKind::FrameDrop,
                Some(port),
                "source MAC pinned to another port",
            );
            return;
        }
        if self.tree.allows(logical, ingress_vlan, false)
            && let Err(reason) =
                self.snooping
                    .inspect(&mut frame, port, ingress_vlan, now.as_duration())
        {
            self.snooping.drops += 1;
            *self.snooping.guard.counters.entry(reason).or_default() += 1;
            ctx.log(
                LogKind::FrameDrop,
                Some(port),
                format!("DHCP snooping VLAN {ingress_vlan}: {reason}"),
            );
            return;
        }
        if let Some(sec) = &mut ingress.security {
            let at = now.as_duration();
            let kind = if sec.sticky {
                Kind::Sticky
            } else {
                Kind::Dynamic
            };
            sec.learned
                .entry(frame.src)
                .or_insert_with(|| Address::new(kind, at))
                .last = at;
            sec.schedule(ctx, port);
        }
        ingress.counters.packets_in += 1;
        ingress.counters.bytes_in += frame.wire_len() as u64;
        self.learn(ctx, ingress_vlan, frame.src, logical, now);
        if !self.tree.allows(logical, ingress_vlan, false) {
            return;
        }
        if frame.vlans.len() < 2 && self.route_frame(ctx, ingress_vlan, &frame) {
            return;
        }
        self.bridge_forward(ctx, ingress_vlan, logical, frame);
    }
    pub(crate) fn bridge_forward(
        &mut self,
        ctx: &mut NetCtx,
        ingress_vlan: u16,
        logical: u16,
        frame: Frame,
    ) {
        let now = ctx.now();
        let key = (ingress_vlan, frame.dst);
        let known = self.mac_table.get(&key).copied().filter(|entry| {
            let p = &self.ports[entry.port as usize];
            self.channels.logical(entry.port) == Some(entry.port)
                && p.is_forwarding()
                && self.tree.allows(entry.port, ingress_vlan, false)
                && p.carries(ingress_vlan)
                && (entry.entry_type != "DYNAMIC"
                    || now.as_duration().saturating_sub(entry.last_seen) < self.aging_time)
        });
        let mut ports = match known {
            Some(entry) if entry.port == logical => return,
            Some(entry) => vec![entry.port],
            None if self
                .mac_table
                .get(&key)
                .is_some_and(|e| e.entry_type != "DYNAMIC") =>
            {
                return;
            }
            None => {
                self.mac_table.remove(&key);
                self.flood_ports(ingress_vlan, logical)
            }
        };
        self.multicast
            .prune(&frame, ingress_vlan, logical, &mut ports, now.as_duration());
        for out in ports {
            self.enqueue_forward(ctx, out, ingress_vlan, frame.clone());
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
            entry_type: if self.ports[port as usize].security.is_some() {
                "SECURE"
            } else {
                "DYNAMIC"
            },
        };
        match self.mac_table.get(&key) {
            Some(old) if old.entry_type == "STATIC" => return,
            Some(old) if old.port == port => {
                self.mac_table.insert(key, fresh);
            }
            Some(old) => {
                ctx.log(
                    LogKind::MacLearn,
                    Some(port),
                    format!(
                        "{} moved from {} to {} (vlan {})",
                        src,
                        self.ports[old.port as usize].name,
                        self.ports[port as usize].name,
                        vlan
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
    fn enqueue_forward(&mut self, ctx: &mut NetCtx, port: u16, vlan: u16, frame: Frame) {
        let due = ctx.now().as_duration() + self.processing_delay;
        self.pending.push_back(PendingForward {
            due,
            port,
            vlan,
            frame,
        });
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
        while self.pending.front().is_some_and(|pf| pf.due <= now) {
            let mut pf = self.pending.pop_front().unwrap();
            if self.channels.logical(pf.port) != Some(pf.port) {
                continue;
            }
            if self
                .mac_table
                .get(&(pf.vlan, pf.frame.dst))
                .is_some_and(|e| e.port != pf.port)
            {
                continue;
            }
            let physical = self.channels.physical(pf.port, &pf.frame);
            let p = &mut self.ports[physical as usize];
            if self.tree.allows(pf.port, pf.vlan, false)
                && p.is_forwarding()
                && p.carries(pf.vlan)
                && self.vlans.contains_key(&pf.vlan)
            {
                if p.tunnel {
                    if pf.frame.outer_vlan() == Some(pf.vlan) {
                        pf.frame.vlans.remove(0);
                    }
                } else if pf.frame.vlans.len() > 1 && (!p.qinq || p.native(pf.vlan)) {
                    continue;
                } else if p.native(pf.vlan) {
                    pf.frame.vlans.clear();
                } else if pf.frame.vlans.is_empty() {
                    pf.frame.vlans.push(VlanTag::new(pf.vlan));
                }
                p.counters.packets_out += 1;
                p.counters.bytes_out += pf.frame.wire_len() as u64;
                ctx.transmit(physical, pf.frame);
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
        self.multicast.expire(ctx.now().as_duration());
        let removed = self.age_out(ctx.now().as_duration());
        if removed > 0 {
            ctx.log(
                LogKind::MacLearn,
                None,
                format!("aged out {removed} MAC entries"),
            );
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
            .filter(|p| {
                p.index != except
                    && self.channels.logical(p.index) == Some(p.index)
                    && self.tree.allows(p.index, vlan, false)
                    && p.is_forwarding()
                    && p.carries(vlan)
            })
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
