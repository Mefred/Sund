//! Router device model.
//!
//! An ISR-style router: GigabitEthernet and Serial interfaces, IPv4
//! forwarding, static routing, and the ping application. Interfaces ship
//! unconfigured, as real routers do.

use std::any::Any;
use std::net::Ipv4Addr;
use std::time::Duration;

use sund_core::NodeId;
use sund_packet::Frame;
use sund_protocols::ping::PingConfig;
use sund_sim::NetCtx;
use sund_sim::device::{Device, DeviceTimerId, PortDesc, PortState};

use crate::ip_stack::{DEFAULT_TTL, IpInterface, IpStack, Route, RouteKind, SendError, timers};
use crate::naming;

/// A simulated router.
#[derive(Clone, Debug)]
pub struct Router {
    pub phy: std::collections::BTreeMap<u16, sund_sim::link::Ethernet>,
    pub discovery: crate::discovery::Discovery,
    node: NodeId,
    name: String,
    ports: Vec<PortDesc>,
    /// IPv4 forwarding stack.
    pub stack: IpStack,
    /// Startup configuration captured with `copy running-config
    /// startup-config` (`None` = never written).
    pub startup_config: Option<Vec<String>>,
    /// Enable secret (v1: stored as entered; see the CLI spec for the
    /// planned hashing work).
    pub enable_secret: Option<String>,
    /// Enable password (legacy form).
    pub enable_password: Option<String>,
}

impl Router {
    /// Renames the device (updates the stack hostname too).
    pub fn set_name(&mut self, name: String) {
        self.name = name.clone();
        self.stack.hostname = name;
    }

    /// Creates a router with `gig_ports` GigabitEthernet and
    /// `serial_ports` Serial interfaces, all unconfigured.
    pub fn new(node: NodeId, name: String, gig_ports: u16, serial_ports: u16) -> Self {
        Router::with_ports(node, name, 0, gig_ports, serial_ports)
    }

    /// Creates a router with explicit FastEthernet, GigabitEthernet and
    /// Serial port counts. Ports are numbered the way IOS numbers the
    /// corresponding Packet Tracer models: `FastEthernet0/0…`,
    /// `GigabitEthernet0/0…`, `Serial0/0/0…`.
    pub fn with_ports(
        node: NodeId,
        name: String,
        fast_ports: u16,
        gig_ports: u16,
        serial_ports: u16,
    ) -> Self {
        let mut ports = Vec::new();
        for i in 0..fast_ports {
            ports.push(naming::fast_ethernet(0, i));
        }
        for i in 0..gig_ports {
            ports.push(naming::gigabit_ethernet(0, i));
        }
        for i in 0..serial_ports {
            ports.push(naming::serial(0, i));
        }
        let mut stack = IpStack::new(name.clone(), ports.len() as u16, true);
        for (i, p) in ports.iter().enumerate() {
            stack.set_interface(IpInterface {
                port: i as u16,
                name: p.name.clone(),
                mac: crate::interface_mac(node, i as u16),
                ip: None,
                mask: None,
                admin_up: false,
                bandwidth_bps: p.default_bandwidth_bps,
                description: String::new(),
                counters: Default::default(),
            });
        }
        Router {
            phy: Default::default(),
            discovery: Default::default(),
            node,
            name,
            ports,
            stack,
            startup_config: None,
            enable_secret: None,
            enable_password: None,
        }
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
            // v1 note: secrets are stored as entered; hashed secrets are
            // tracked in docs/specifications/ios-cli.md.
            lines.push(format!("enable secret {secret}"));
        } else if let Some(pw) = &self.enable_password {
            lines.push(format!("enable password {pw}"));
        }
        if let Some(v) = &self.stack.v6 {
            lines.extend(v.config(false));
        }
        self.stack.ospf_config(&mut lines);
        self.stack.acl_config(&mut lines);
        for iface in self.stack.configured_interfaces() {
            lines.push(format!("interface {}", iface.name));
            if let Some(sub) = self.stack.dot1q.get(&iface.port) {
                if let Some(v) = sub.vlan {
                    lines.push(format!(
                        " encapsulation dot1Q {v}{}",
                        if sub.native { " native" } else { "" }
                    ));
                }
            }
            if let Some(pool) = self
                .stack
                .v6
                .as_ref()
                .and_then(|v| v.pool.as_ref())
                .filter(|p| p.interface == Some(iface.port))
            {
                lines.push(format!(" ipv6 dhcp server {}", pool.name));
            }
            if let Some(role) = self
                .stack
                .nat
                .as_ref()
                .and_then(|n| n.roles.get(&iface.port))
            {
                lines.push(format!(" ip nat {}", role.name()));
            }
            self.stack.binding_config(&mut lines, iface.port);
            if !iface.description.is_empty() {
                lines.push(format!(" description {}", iface.description));
            }
            if let (Some(ip), Some(mask)) = (iface.ip, iface.mask) {
                lines.push(format!(" ip address {} {}", ip, mask));
            }
            lines.push(
                if iface.admin_up {
                    " no shutdown"
                } else {
                    " shutdown"
                }
                .into(),
            );
            lines.push("exit".to_string());
        }
        self.stack.rip_config(&mut lines);
        if let Some(n) = &self.stack.nat {
            for (local, global) in &n.statics {
                lines.push(format!("ip nat inside source static {local} {global}"));
            }
            if let Some((id, i)) = n.overload
                && let Some(iface) = self.stack.interface(i)
            {
                lines.push(format!(
                    "ip nat inside source list {id} interface {} overload",
                    iface.name
                ));
            }
        }
        self.stack.static_config(&mut lines);
        if let Some(pool) = self.stack.dhcp_pool.as_ref() {
            let name = self
                .stack
                .dhcp_pool_name
                .clone()
                .unwrap_or_else(|| "POOL1".to_string());
            lines.push(format!("ip dhcp pool {name}"));
            if let Some(mask) = pool.mask() {
                let network = Ipv4Addr::from(u32::from(pool.start()) & u32::from(mask));
                lines.push(format!(" network {network} {mask}"));
            } else {
                lines.push(format!(" network {} 255.255.255.0", pool.start()));
            }
            if let Some(gateway) = pool.gateway() {
                lines.push(format!(" default-router {gateway}"));
            }
            for dns in pool.dns() {
                lines.push(format!(" dns-server {dns}"));
            }
            let lease = pool.lease_seconds();
            lines.push(format!(
                " lease {} {} {}",
                lease / 86_400,
                (lease % 86_400) / 3_600,
                (lease % 3_600) / 60
            ));
            lines.push("exit".to_string());
        }
        for (name, addresses) in self.stack.dns_zone.entries() {
            for address in addresses {
                lines.push(format!("ip host {name} {address}"));
            }
        }
        self.stack.passive_config(&mut lines);
        lines
    }

    /// Resets the router to factory state (used by `reload`).
    pub fn reset_to_defaults(&mut self) {
        self.phy.clear();
        self.discovery.reset();
        let name = self.name.clone();
        let ports = self.ports.clone();
        let mut stack = IpStack::new(name.clone(), ports.len() as u16, true);
        for (i, p) in ports.iter().enumerate() {
            stack.set_interface(IpInterface {
                port: i as u16,
                name: p.name.clone(),
                mac: crate::interface_mac(self.node, i as u16),
                ip: None,
                mask: None,
                admin_up: false,
                bandwidth_bps: p.default_bandwidth_bps,
                description: String::new(),
                counters: Default::default(),
            });
        }
        // The scheduler retains the outstanding tick across a device reload.
        stack.carrier = std::mem::take(&mut self.stack.carrier);
        stack.rip_pending = self.stack.rip_pending;
        stack.ospf_pending = self.stack.ospf_pending;
        self.stack = stack;
        self.enable_secret = None;
        self.enable_password = None;
    }

    /// Adds a static route.
    pub fn add_static_route(
        &mut self,
        dst: std::net::Ipv4Addr,
        mask: std::net::Ipv4Addr,
        gateway: Option<std::net::Ipv4Addr>,
        out_iface: Option<u16>,
    ) {
        self.add_route_with_distance(dst, mask, gateway, out_iface, 1)
    }

    pub fn add_route_with_distance(
        &mut self,
        dst: std::net::Ipv4Addr,
        mask: std::net::Ipv4Addr,
        gateway: Option<std::net::Ipv4Addr>,
        out_iface: Option<u16>,
        distance: u8,
    ) {
        self.stack
            .add_route_with_distance(dst, mask, gateway, out_iface, distance);
    }

    /// Pings a destination (source address = egress interface).
    pub fn ping(&mut self, ctx: &mut NetCtx, dst: std::net::Ipv4Addr) -> Result<u32, SendError> {
        self.stack.ios_ping(ctx, dst)
    }
}
impl IpStack {
    pub fn ios_ping(&mut self, ctx: &mut NetCtx, dst: Ipv4Addr) -> Result<u32, SendError> {
        let source = self
            .lookup_route(dst)
            .and_then(|r| self.interface(r.out_iface))
            .and_then(|i| i.ip)
            .ok_or(SendError::NoRoute)?;
        let config = PingConfig::ios_default(dst, source);
        let id = self.ping_start(ctx, config);
        ctx.schedule_timer(Duration::ZERO, timers::id(timers::PING_SEND, id));
        Ok(id)
    }
}

impl Device for Router {
    fn cable_changed(&mut self, port: u16, connected: bool) {
        if !connected {
            self.discovery.forget(port);
        }
        if connected {
            self.stack.carrier.insert(port);
        } else {
            self.stack.carrier.remove(&port);
        }
        let Some(p) = &mut self.stack.ospf else {
            return;
        };
        if p.broadcast.contains(&port) {
            p.reset_port(port);
        }
        for (&i, sub) in &self.stack.dot1q {
            if sub.parent == port && p.broadcast.contains(&i) {
                p.reset_port(i);
            }
        }
    }

    fn node(&self) -> NodeId {
        self.node
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind_name(&self) -> &'static str {
        "Router"
    }

    fn ports(&self) -> &[PortDesc] {
        &self.ports
    }

    fn ethernet(&self, port: u16) -> sund_sim::link::Ethernet {
        self.phy.get(&port).copied().unwrap_or_default()
    }
    fn port_state(&self, port: u16) -> PortState {
        match self.stack.interface(port) {
            Some(i) if i.admin_up => PortState::Up,
            Some(_) => PortState::AdminDown,
            None => PortState::Down,
        }
    }

    fn handle_frame(&mut self, ctx: &mut NetCtx, port: u16, frame: Frame) {
        if self.port_state(port) == PortState::Up && self.discovery.receive(ctx, port, &frame) {
            return;
        }
        self.stack.receive_frame(ctx, port, frame);
    }

    fn handle_timer(&mut self, ctx: &mut NetCtx, timer: DeviceTimerId) {
        if timer.kind == crate::discovery::TICK {
            self.discovery
                .tick(ctx, timer.aux, &self.name, &self.ports, true, |i| {
                    self.stack.interface(i).is_some_and(|p| p.admin_up)
                });
            return;
        }
        self.stack.handle_timer(ctx, timer);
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

// DEFAULT_TTL is used by the stack; silence unused-import in some builds.
const _: u8 = DEFAULT_TTL;

impl IpStack {
    pub(crate) fn acl_config(&self, lines: &mut Vec<String>) {
        if let Some(filters) = &self.filters {
            for (&id, list) in &filters.lists {
                for (rule, _) in &list.entries {
                    lines.push(format!(
                        "access-list {id} {}",
                        rule.description(crate::acl::extended(id).unwrap_or(false))
                    ))
                }
            }
        }
    }
}

impl IpStack {
    pub(crate) fn binding_config(&self, lines: &mut Vec<String>, port: u16) {
        if let Some(v) = &self.v6 {
            for (_, p) in v.all().filter(|(i, _)| *i == port) {
                lines.push(format!(" ipv6 address {p}"))
            }
            for (&(i, prefix), &(valid, preferred)) in &v.prefix_lifetimes {
                if i == port {
                    lines.push(format!(" ipv6 nd prefix {prefix} {valid} {preferred}"))
                }
            }
            if let Some(n) = v.lifetime.get(&port) {
                lines.push(format!(" ipv6 nd ra lifetime {n}"))
            }
            if let Some(period) = v.interval(port) {
                lines.push(format!(" ipv6 nd ra interval {period}"))
            }
            if v.suppress.contains(&port) {
                lines.push(" ipv6 nd ra suppress all".into())
            }
            if let Some(n) = v.mtu.get(&port) {
                lines.push(format!(" ipv6 mtu {n}"))
            }
        }
        if self.mtu(port) != 1500 {
            lines.push(format!(" ip mtu {}", self.mtu(port)));
        }
        if let Some(p) = &self.ospf {
            if p.broadcast.contains(&port) {
                lines.push(" ip ospf network broadcast".into());
            }
            if let Some(priority) = p.priorities.get(&port) {
                lines.push(format!(" ip ospf priority {priority}"));
            }
        }
        if self
            .ospf
            .as_ref()
            .is_some_and(|p| p.multipoint.contains(&port))
        {
            lines.push(" ip ospf network point-to-multipoint".into());
        }
        if let Some(&(hello, dead)) = self.ospf.as_ref().and_then(|p| p.intervals.get(&port)) {
            if hello != 10 {
                lines.push(format!(" ip ospf hello-interval {hello}"));
            }
            if dead != 40 {
                lines.push(format!(" ip ospf dead-interval {dead}"));
            }
        }
        if let Some(cost) = self.ospf.as_ref().and_then(|p| p.costs.get(&port)) {
            lines.push(format!(" ip ospf cost {cost}"));
        }
        if let Some(filters) = &self.filters {
            for dir in [crate::acl::Direction::In, crate::acl::Direction::Out] {
                if let Some(id) = filters.bindings.get(&(port, dir)) {
                    lines.push(format!(" ip access-group {id} {}", dir.name()));
                }
            }
        }
        if let Some(server) = self.helpers.get(&port) {
            lines.push(format!(" ip helper-address {server}"));
        }
    }
}

impl IpStack {
    pub(crate) fn rip_config(&self, lines: &mut Vec<String>) {
        if let Some(rip) = &self.rip {
            lines.push("router rip".into());
            if rip.v2 {
                lines.push(" version 2".into());
            }
            for n in &rip.networks {
                lines.push(format!(" network {n}"));
            }
            lines.push("exit".into());
        }
    }
}

impl IpStack {
    pub(crate) fn static_config(&self, lines: &mut Vec<String>) {
        if let Some(v) = &self.v6 {
            for (prefix, &port) in &v.scopes {
                if let (Some(iface), Some(gw)) = (self.interface(port), v.routes.get(prefix)) {
                    lines.push(format!("ipv6 route {prefix} {} {gw}", iface.name));
                }
            }
        }
        for (&id, &i) in &self.static_routes.tracks {
            if let Some(iface) = self.interface(i) {
                lines.push(format!("track {id} interface {} line-protocol", iface.name));
            }
        }
        for r in self.static_routes.routes() {
            let gw = match r.gateway {
                Some(g) => g.to_string(),
                None => self
                    .interface(r.out_iface)
                    .map(|i| i.name.clone())
                    .unwrap_or_default(),
            };
            let suffix = if r.distance == 1 {
                String::new()
            } else {
                format!(" {}", r.distance)
            };
            let track = self
                .static_routes
                .track_for(r)
                .map_or_else(String::new, |n| format!(" track {n}"));
            lines.push(format!(
                "ip route {} {} {}{}{}",
                r.dst, r.mask, gw, suffix, track
            ));
        }
    }
    pub fn add_route_with_distance(
        &mut self,
        dst: std::net::Ipv4Addr,
        mask: std::net::Ipv4Addr,
        gateway: Option<std::net::Ipv4Addr>,
        out_iface: Option<u16>,
        distance: u8,
    ) {
        let out = out_iface.unwrap_or_else(|| {
            gateway
                .and_then(|g| self.interface_for_subnet(g))
                .map(|i| i.port)
                .unwrap_or(0)
        });
        self.static_routes.add(Route {
            dst,
            mask,
            gateway,
            out_iface: out,
            kind: RouteKind::Static,
            distance,
        });
    }
}
