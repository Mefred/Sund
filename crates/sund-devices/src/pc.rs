//! Desktop PC device model.
//!
//! A PC has one FastEthernet interface, a simple IPv4 host stack (no
//! forwarding), and the ping application. Configuration happens through
//! the console `ipconfig` command (Packet Tracer semantics) rather than an
//! IOS configuration mode.

use std::any::Any;
use std::net::Ipv4Addr;

use sund_core::NodeId;
use sund_packet::Frame;
use sund_sim::device::{Device, DeviceTimerId, PortDesc, PortState, PortType};
use sund_sim::NetCtx;

use crate::ip_stack::{IpStack, SendError};

/// A simulated desktop computer.
#[derive(Clone, Debug)]
pub struct Pc {
    node: NodeId,
    name: String,
    ports: Vec<PortDesc>,
    /// IPv4 host stack (index 0 holds the single interface).
    pub stack: IpStack,
    /// DNS server for future use.
    pub dns_server: Option<Ipv4Addr>,
}

impl Pc {
    /// Creates a PC with one FastEthernet interface (unconfigured).
    pub fn new(node: NodeId, name: String) -> Self {
        let ports = vec![PortDesc {
            name: "FastEthernet0".to_string(),
            default_bandwidth_bps: 100_000_000,
            port_type: PortType::Ethernet,
        }];
        let mut stack = IpStack::new(name.clone(), 1, false);
        stack.set_interface(crate::ip_stack::IpInterface {
            port: 0,
            name: "FastEthernet0".to_string(),
            mac: crate::interface_mac(node, 0),
            ip: None,
            mask: None,
            admin_up: true,
            bandwidth_bps: 100_000_000,
            description: String::new(),
            counters: Default::default(),
        });
        Pc {
            node,
            name,
            ports,
            stack,
            dns_server: None,
        }
    }

    /// Configures the PC's IPv4 address and mask (ipconfig /ip).
    pub fn set_ipv4(&mut self, ip: Option<Ipv4Addr>, mask: Option<Ipv4Addr>) {
        if let Some(iface) = self.stack.interface_mut(0) {
            iface.ip = ip;
            iface.mask = mask;
        }
    }

    /// Sets the default gateway (a static default route).
    pub fn set_gateway(&mut self, gw: Option<Ipv4Addr>) {
        self.stack.static_routes.remove(Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED);
        if let Some(gw) = gw {
            self.stack.static_routes.add(sund_sim_route_default(gw, 0));
        }
    }

    /// The configured default gateway, if any.
    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.stack
            .static_routes
            .routes()
            .iter()
            .find(|r| r.dst == Ipv4Addr::UNSPECIFIED && r.mask == Ipv4Addr::UNSPECIFIED)
            .and_then(|r| r.gateway)
    }

    /// Renders the `ipconfig` output shown in the console.
    pub fn ipconfig_output(&self, all: bool) -> Vec<String> {
        let iface = self.stack.interface(0);
        let mut out = vec![format!("{} Windows-like ipconfig (Sund console)", self.name)];
        if let Some(i) = iface {
            out.push(format!("  Interface:     {}", i.name));
            out.push(format!(
                "  MAC Address:   {}",
                i.mac.to_cisco_string()
            ));
            match (i.ip, i.mask) {
                (Some(ip), Some(mask)) => {
                    out.push(format!("  IPv4 Address:  {}", ip));
                    out.push(format!("  Subnet Mask:   {}", mask));
                }
                _ => out.push("  IPv4 Address:  (not configured)".to_string()),
            }
            match self.gateway() {
                Some(gw) => out.push(format!("  Default Gateway: {}", gw)),
                None => out.push("  Default Gateway: (none)".to_string()),
            }
            if all {
                match self.dns_server {
                    Some(dns) => out.push(format!("  DNS Server:    {}", dns)),
                    None => out.push("  DNS Server:    (none)".to_string()),
                }
            }
        }
        out
    }
}

/// Builds the default route structure without importing `Route` at call
/// sites (local helper).
fn sund_sim_route_default(gateway: Ipv4Addr, out_iface: u16) -> crate::ip_stack::Route {
    crate::ip_stack::Route {
        dst: Ipv4Addr::UNSPECIFIED,
        mask: Ipv4Addr::UNSPECIFIED,
        gateway: Some(gateway),
        out_iface,
        kind: crate::ip_stack::RouteKind::Static,
        distance: 1,
    }
}

impl Device for Pc {
    fn node(&self) -> NodeId {
        self.node
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn kind_name(&self) -> &'static str {
        "PC"
    }

    fn ports(&self) -> &[PortDesc] {
        &self.ports
    }

    fn port_state(&self, port: u16) -> PortState {
        match self.stack.interface(port) {
            Some(i) if i.admin_up => PortState::Up,
            Some(_) => PortState::AdminDown,
            None => PortState::Down,
        }
    }

    fn handle_frame(&mut self, ctx: &mut NetCtx, port: u16, frame: Frame) {
        self.stack.receive_frame(ctx, port, frame);
    }

    fn handle_timer(&mut self, ctx: &mut NetCtx, timer: DeviceTimerId) {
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

impl Pc {
    /// Pings a destination using the quick profile.
    pub fn ping(&mut self, ctx: &mut NetCtx, dst: Ipv4Addr) -> Result<u32, SendError> {
        let source = self
            .stack
            .interface(0)
            .and_then(|i| i.ip)
            .ok_or(SendError::InterfaceDown)?;
        let config = sund_protocols::ping::PingConfig::quick(dst, source);
        let id = self.stack.ping_start(ctx, config);
        ctx.schedule_timer(
            std::time::Duration::ZERO,
            sund_sim::device::DeviceTimerId::new(crate::ip_stack::timers::PING_SEND, id),
        );
        Ok(id)
    }
}

// Ensure PortType import is used.
const _: Option<PortType> = None;
