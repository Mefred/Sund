//! Layer-2 switch device model (Catalyst-style).
//!
//! Provides FastEthernet access ports plus optional GigabitEthernet
//! uplinks, VLAN database, MAC learning, and trunking. Multilayer profiles attach an IPv4 stack to VLAN interfaces.

use std::any::Any;

use sund_core::NodeId;
use sund_packet::Frame;
use sund_sim::NetCtx;
use sund_sim::device::{Device, DeviceTimerId, PortDesc, PortState, PortType};

use crate::naming;
use crate::switch_kernel::{
    PortMode, SwitchKernel, SwitchPort, TIMER_MAC_AGING, TIMER_SWITCH_FORWARD,
};

/// A simulated access switch.
#[derive(Clone, Debug)]
pub struct Switch {
    pub phy: std::collections::BTreeMap<u16, sund_sim::link::Ethernet>,
    pub discovery: crate::discovery::Discovery,
    node: NodeId,
    name: String,
    ports: Vec<PortDesc>,
    /// Layer-2 kernel.
    pub kernel: SwitchKernel,
    /// Startup configuration captured with `copy running-config
    /// startup-config` (`None` = never written).
    pub startup_config: Option<Vec<String>>,
    /// Enable secret (v1: stored as entered).
    pub enable_secret: Option<String>,
    /// Enable password (legacy form).
    pub enable_password: Option<String>,
}

impl Switch {
    fn span(&self, ctx: &mut NetCtx, rx: Option<(u16, &Frame)>) {
        let span = self.kernel.span;
        if let (Some(src), Some(dst)) = (span.source, span.dest)
            && span.active(&self.kernel.ports)
        {
            if span.tx {
                ctx.mirror_egress(src, dst);
            }
            if span.rx
                && let Some((i, f)) = rx
                && i == src
            {
                ctx.transmit(dst, f.clone());
            }
        }
    }
    /// Renames the device.
    pub fn set_name(&mut self, name: String) {
        self.name = name;
    }

    /// Creates a switch with `fast_ports` FastEthernet ports (numbered
    /// from 0/1) and `gig_uplinks` GigabitEthernet uplinks (0/1..).
    pub fn new(node: NodeId, name: String, fast_ports: u16, gig_uplinks: u16) -> Self {
        let mut ports: Vec<PortDesc> = Vec::new();
        for i in 0..fast_ports {
            ports.push(naming::fast_ethernet(0, i + 1));
        }
        for i in 0..gig_uplinks {
            ports.push(naming::gigabit_ethernet(0, i + 1));
        }
        let kernel_ports = ports
            .iter()
            .enumerate()
            .map(|(i, p)| SwitchPort {
                index: i as u16,
                name: p.name.clone(),
                mac: crate::interface_mac(node, i as u16),
                admin_up: true,
                mode: PortMode::Access(1),
                bandwidth_bps: p.default_bandwidth_bps,
                description: String::new(),
                monitor: false,
                routed: false,
                dtp: Default::default(),
                voice: None,
                tunnel: false,
                qinq: false,
                policy: Default::default(),
                bpdu_disabled: None,
                storm: None,
                security: None,
                path_cost: None,
                counters: Default::default(),
            })
            .collect();
        Switch {
            phy: Default::default(),
            discovery: Default::default(),
            node,
            name,
            ports,
            kernel: SwitchKernel::new(kernel_ports),
            startup_config: None,
            enable_secret: None,
            enable_password: None,
        }
    }

    pub fn ping(
        &mut self,
        ctx: &mut NetCtx,
        dst: std::net::Ipv4Addr,
    ) -> Result<u32, crate::ip_stack::SendError> {
        self.kernel.sync_svis(ctx);
        self.kernel
            .svis
            .as_mut()
            .ok_or(crate::ip_stack::SendError::NoRoute)?
            .stack
            .ios_ping(ctx, dst)
    }
    pub fn enable_multilayer(&mut self) {
        self.kernel.svis = Some(Box::new(crate::svi::Svis::new(
            self.name.clone(),
            crate::interface_mac(self.node, 0),
        )));
    }
    /// Generates the running configuration as IOS lines.
    pub fn running_config(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!("hostname {}", self.name));
        self.discovery.config(&self.ports, &mut lines);
        for (&i, settings) in &self.phy {
            settings.config(&mut lines, &self.ports[i as usize].name)
        }
        if let Some(secret) = &self.enable_secret {
            lines.push(format!("enable secret {secret}"));
        } else if let Some(pw) = &self.enable_password {
            lines.push(format!("enable password {pw}"));
        }
        if self.kernel.bpdu_recovery {
            lines.push("errdisable recovery cause bpduguard".into());
        }
        if self.kernel.recovery_interval != 300 {
            lines.push(format!(
                "errdisable recovery interval {}",
                self.kernel.recovery_interval
            ));
        }
        let tree = &self.kernel.tree;
        if tree.mode() != "stp" {
            lines.push(format!("spanning-tree mode {}", tree.mode()));
        }
        if let Some(r) = tree.region() {
            let config = r.lines();
            if !config.is_empty() {
                lines.push("spanning-tree mst configuration".into());
                lines.extend(config.into_iter().map(|l| format!(" {l}")));
                lines.push("exit".into());
            }
        }
        for (id, p) in &tree.mst_priorities {
            lines.push(format!("spanning-tree mst {id} priority {p}"));
        }
        if tree.vlan != 0 {
            for (v, p) in &tree.priorities {
                lines.push(format!("spanning-tree vlan {v} priority {p}"));
            }
        }
        if self.kernel.tree.priority != 32768 {
            lines.push(format!(
                "spanning-tree priority {}",
                self.kernel.tree.priority
            ));
        }
        for (id, vlan_name) in &self.kernel.vlans {
            if *id != 1 {
                lines.push(format!("vlan {}", id));
                lines.push(format!(" name {}", vlan_name));
                lines.push("exit".into());
            }
        }
        let policy = &self.kernel.snooping;
        if policy.guard.option82 {
            lines.push("ip dhcp snooping information option".into());
        }
        for v in &policy.guard.dai {
            lines.push(format!("ip arp inspection vlan {v}"));
        }
        if policy.enabled {
            lines.push("ip dhcp snooping".into());
        }
        for v in &policy.vlans {
            lines.push(format!("ip dhcp snooping vlan {v}"));
        }
        for p in &self.kernel.ports {
            let guards = policy.guard.port_config(p.index);
            if !guards.is_empty() {
                lines.push(format!("interface {}", p.name));
                lines.extend(guards);
                lines.push("exit".into());
            }
            if policy.trusted.contains(&p.index) {
                lines.extend([
                    format!("interface {}", p.name),
                    " ip dhcp snooping trust".into(),
                    "exit".into(),
                ]);
            }
            let plines = p.config_lines();
            if !plines.is_empty() {
                lines.extend(plines);
                lines.push("exit".to_string());
            }
        }
        for (&i, &(key, mode)) in &self.kernel.channels.config {
            lines.extend([
                format!("interface {}", self.kernel.ports[i as usize].name),
                format!(" channel-group {key} mode {}", mode.name()),
                "exit".into(),
            ]);
        }
        for (g, n) in &self.kernel.channels.minimum {
            lines.extend([
                format!("interface Port-channel{g}"),
                format!(" port-channel min-links {n}"),
                "exit".into(),
            ]);
        }
        for g in &self.kernel.channels.disabled {
            lines.extend([
                format!("interface Port-channel{g}"),
                " shutdown".into(),
                "exit".into(),
            ]);
        }
        if let Some(s) = &self.kernel.svis {
            s.config(&mut lines);
        }
        for ((v, mac), e) in self.kernel.mac_table_sorted() {
            if e.entry_type == "STATIC" {
                lines.push(format!(
                    "mac address-table static {mac} vlan {v} interface {}",
                    self.kernel.ports[e.port as usize].name
                ));
            }
        }
        for (i, name) in ["ip igmp", "ipv6 mld"].iter().enumerate() {
            if let Some(src) = self.kernel.multicast.querier[i] {
                lines.push(format!("{name} snooping querier address {src}"));
            }
            if self.kernel.multicast.enabled[i] {
                lines.push(format!("{name} snooping"));
            }
        }
        let span = self.kernel.span;
        if let Some(i) = span.source {
            lines.push(format!(
                "monitor session 1 source interface {} {}",
                self.ports[i as usize].name,
                span.direction()
            ));
        }
        if let Some(i) = span.dest {
            lines.push(format!(
                "monitor session 1 destination interface {}",
                self.ports[i as usize].name
            ));
        }
        self.kernel.vtp.config(&mut lines);
        let balance = self.kernel.channels.balance;
        if balance != crate::lacp::Balance::default() {
            lines.push(format!("port-channel load-balance {}", balance.name()));
        }
        lines
    }

    /// Resets the switch to factory state (used by `reload`).
    pub fn reset_to_defaults(&mut self) {
        self.phy.clear();
        self.discovery.reset();
        let name = self.name.clone();
        let fast = self
            .kernel
            .ports
            .iter()
            .filter(|p| p.name.starts_with("Fast"))
            .count() as u16;
        let gigs = self
            .kernel
            .ports
            .iter()
            .filter(|p| p.name.starts_with("Gig"))
            .count() as u16;
        let fresh = Switch::new(self.node, name, fast, gigs);
        let mut tree = std::mem::take(&mut self.kernel.tree);
        tree.reset();
        let pending = self
            .kernel
            .svis
            .as_ref()
            .map(|s| (s.stack.rip_pending, s.stack.ospf_pending));
        self.kernel = fresh.kernel;
        if let Some((pending, ospf)) = pending {
            self.enable_multilayer();
            self.kernel.svis.as_mut().unwrap().stack.rip_pending = pending;
            self.kernel.svis.as_mut().unwrap().stack.ospf_pending = ospf;
        }
        self.kernel.tree = tree;
        self.enable_secret = None;
        self.enable_password = None;
    }
}

impl Device for Switch {
    fn cable_changed(&mut self, i: u16, connected: bool) {
        if !connected {
            self.discovery.forget(i);
        }
        if connected {
            return;
        }
        self.kernel.multicast.forget(i);
        self.kernel.snooping.forget(i);
        if let Some(sec) = &mut self.kernel.ports[i as usize].security {
            sec.reset_dynamic();
        }
        self.kernel
            .mac_table
            .retain(|_, e| e.port != i || e.entry_type == "STATIC");
        self.kernel.sync_secure(i, Default::default());
    }
    fn is_bridge(&self) -> bool {
        true
    }
    fn bridge_link(&mut self, ctx: &mut NetCtx, port: u16, connected: bool) {
        self.kernel.ports[port as usize].reset_dtp();
        self.kernel.channels.invalidate(port);
        self.kernel.tree.change(ctx, port, connected);
        self.kernel.topology_change();
    }
    fn node(&self) -> NodeId {
        self.node
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind_name(&self) -> &'static str {
        "Switch"
    }

    fn ports(&self) -> &[PortDesc] {
        &self.ports
    }

    fn ethernet(&self, port: u16) -> sund_sim::link::Ethernet {
        self.phy.get(&port).copied().unwrap_or_default()
    }
    fn port_state(&self, port: u16) -> PortState {
        match self.kernel.ports.get(port as usize) {
            Some(p) if p.is_forwarding() || p.monitor && p.admin_up => PortState::Up,
            Some(p) if p.admin_up => PortState::Down,
            Some(_) => PortState::AdminDown,
            None => PortState::Down,
        }
    }

    fn handle_frame(&mut self, ctx: &mut NetCtx, port: u16, frame: Frame) {
        if self.kernel.span.dest == Some(port) {
            return;
        }
        self.span(ctx, Some((port, &frame)));
        if self.port_state(port) == PortState::Up && self.discovery.receive(ctx, port, &frame) {
            return;
        }
        self.kernel.receive_frame(ctx, port, frame);
    }

    fn handle_timer(&mut self, ctx: &mut NetCtx, timer: DeviceTimerId) {
        self.span(ctx, None);
        if timer.kind == crate::multicast::LAST_LISTENER {
            self.kernel.last_listener_tick(ctx);
            return;
        }
        if timer.kind == crate::multicast::QUERY {
            self.kernel.query_tick(ctx, timer.aux);
            return;
        }
        if timer.kind == crate::discovery::TICK {
            self.discovery
                .tick(ctx, timer.aux, &self.name, &self.ports, false, |i| {
                    self.kernel.ports[i as usize].is_forwarding()
                });
            return;
        }
        match timer.kind {
            crate::secure::AGE => self.kernel.age_secure(ctx, timer.aux as u16),
            crate::stp::RECOVER => self.kernel.recover_bpdu(ctx, timer.aux as u16),
            crate::stp::TICK => {
                self.kernel.control_tick(ctx);
                if self.kernel.channels.tick(ctx, &self.kernel.ports) {
                    let ch = &self.kernel.channels;
                    self.kernel
                        .snooping
                        .revalidate(|_, i| ch.logical(i).is_some());
                    self.kernel.topology_change();
                    for &i in self.kernel.channels.config.keys() {
                        if self.kernel.channels.logical(i) != Some(i) {
                            self.kernel.tree.invalidate(i);
                        }
                    }
                }
                if self.kernel.tree.tick(
                    ctx,
                    &self.kernel.ports,
                    &self.kernel.vlans,
                    &self.kernel.channels,
                ) {
                    self.kernel.flush_tree_changes()
                }
            }
            TIMER_SWITCH_FORWARD => self.kernel.forward_tick(ctx),
            TIMER_MAC_AGING => self.kernel.aging_tick(ctx),
            _ => self.kernel.svi_timer(ctx, timer),
        }
    }

    fn clone_box(&self) -> Box<dyn Device> {
        Box::new(self.clone())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

// PortType is used indirectly via ports; keep the import referenced.
const _: Option<PortType> = None;
