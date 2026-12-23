//! Concrete device models for Sund.
//!
//! The crate is organized as kernels plus devices:
//!
//! * [`ip_stack`] — the shared IPv4 kernel: interfaces, ARP, routing,
//!   forwarding, ICMP, and the ping application. PCs and routers embed it.
//! * [`switch_kernel`] — the Layer-2 kernel: MAC learning, VLAN-aware
//!   forwarding, trunking.
//! * [`pc`], [`router_dev`], [`switch_dev`] — devices that bind kernels to
//!   simulated hardware (ports, names, configuration).
//!
//! Device models are deterministic and depend only on `sund-sim`,
//! `sund-protocols`, and `sund-packet`.

pub mod acl;
mod datagram;
pub mod diagnostics;
pub mod discovery;
mod hub;
pub mod inspection;
pub mod ip_stack;
pub mod ipv6;
pub mod lacp;
pub mod multicast;
pub mod naming;
pub mod nat;
pub mod ospf;
pub mod pc;
pub mod rip;
pub mod router_dev;
pub mod secure;
pub mod snooping;
pub mod sockets;
pub mod stp;
pub mod svi;
pub mod switch_dev;
pub mod switch_kernel;
pub mod tcp;
pub mod vlan_control;

use sund_core::NodeId;
use sund_sim::device::Device;

pub use ip_stack::{ArpCache, IpInterface, IpStack, Route, RouteKind, StaticRouteTable};
pub use pc::Pc;
pub use router_dev::Router;
pub use switch_dev::Switch;
pub use switch_kernel::{PortMode, SwitchKernel, SwitchPort};

/// The class of a device.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum DeviceKind {
    Hub,
    /// End host (desktop PC).
    Pc,
    /// Layer 2 switch.
    Switch,
    /// Router.
    Router,
    /// Multilayer switch with IPv4 VLAN interfaces.
    L3Switch,
    /// Server (not yet modeled; reserved).
    Server,
    /// Wireless access point (not yet modeled; reserved).
    AccessPoint,
}

impl DeviceKind {
    /// Parses a kind from a lowercase name, as used in topology files.
    pub fn parse(s: &str) -> Option<DeviceKind> {
        match s.to_ascii_lowercase().as_str() {
            "hub" => Some(DeviceKind::Hub),
            "pc" | "desktop" | "laptop" => Some(DeviceKind::Pc),
            "switch" | "l2-switch" => Some(DeviceKind::Switch),
            "router" => Some(DeviceKind::Router),
            "l3-switch" | "multilayer-switch" => Some(DeviceKind::L3Switch),
            "server" => Some(DeviceKind::Server),
            "access-point" | "ap" => Some(DeviceKind::AccessPoint),
            _ => None,
        }
    }

    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            DeviceKind::Hub => "hub",
            DeviceKind::Pc => "pc",
            DeviceKind::Switch => "switch",
            DeviceKind::Router => "router",
            DeviceKind::L3Switch => "l3-switch",
            DeviceKind::Server => "server",
            DeviceKind::AccessPoint => "access-point",
        }
    }
}

/// Model parameters used when instantiating a device.
#[derive(Clone, Debug)]
pub enum DeviceModel {
    Hub,
    /// Generic PC with one FastEthernet port.
    Pc,
    Multilayer {
        fast_ports: u16,
        gig_uplinks: u16,
    },
    /// Catalyst-style access switch.
    Switch2960 {
        fast_ports: u16,
        gig_uplinks: u16,
    },
    /// ISR-style router.
    Router2911 {
        gig_ports: u16,
        serial_ports: u16,
    },
    /// Router with an explicit FastEthernet / GigabitEthernet / Serial
    /// port layout (used when importing models such as the 1841 or 2811).
    RouterPorts {
        fast_ports: u16,
        gig_ports: u16,
        serial_ports: u16,
    },
}

impl Default for DeviceModel {
    fn default() -> Self {
        DeviceModel::Pc
    }
}

/// Instantiates a device of the given kind and model.
///
/// # Panics
/// Panics only if the kind/model combination is not yet implemented —
/// callers are expected to check [`DeviceKind`] against the supported set
/// first (`DeviceKind::Pc`, `DeviceKind::Switch`, `DeviceKind::Router`).
pub fn create_device(
    kind: DeviceKind,
    model: &DeviceModel,
    node: NodeId,
    name: String,
) -> Box<dyn Device> {
    match (kind, model) {
        (DeviceKind::Hub, DeviceModel::Hub) => Box::new(hub::Hub::new(node, name)),
        (DeviceKind::Pc, _) => Box::new(Pc::new(node, name)),
        (
            DeviceKind::Switch | DeviceKind::L3Switch,
            DeviceModel::Multilayer {
                fast_ports,
                gig_uplinks,
            },
        ) => {
            let mut sw = Switch::new(node, name, *fast_ports, *gig_uplinks);
            sw.enable_multilayer();
            Box::new(sw)
        }
        (
            DeviceKind::Switch,
            DeviceModel::Switch2960 {
                fast_ports,
                gig_uplinks,
            },
        ) => Box::new(Switch::new(node, name, *fast_ports, *gig_uplinks)),
        (
            DeviceKind::Router,
            DeviceModel::Router2911 {
                gig_ports,
                serial_ports,
            },
        ) => Box::new(Router::new(node, name, *gig_ports, *serial_ports)),
        (
            DeviceKind::Router,
            DeviceModel::RouterPorts {
                fast_ports,
                gig_ports,
                serial_ports,
            },
        ) => Box::new(Router::with_ports(
            node,
            name,
            *fast_ports,
            *gig_ports,
            *serial_ports,
        )),
        (kind, _) => {
            // Reserved kinds fall back to their closest implemented model
            // rather than failing the build.
            match kind {
                DeviceKind::L3Switch => {
                    let mut sw = Switch::new(node, name, 0, 8);
                    sw.enable_multilayer();
                    Box::new(sw)
                }
                DeviceKind::Router => Box::new(Router::new(node, name, 2, 2)),
                DeviceKind::Server => Box::new(Pc::new(node, name)),
                _ => Box::new(Pc::new(node, name)),
            }
        }
    }
}

/// Locally administered OUI prefix used for all Sund device MACs:
/// `02:53:4e` (bit 0 clear = unicast, bit 1 set = locally administered),
/// followed by node index (2 bytes) and interface index (1 byte).
pub const SUND_MAC_PREFIX: [u8; 3] = [0x02, 0x53, 0x4E];

/// Deterministic per-interface MAC address.
pub fn interface_mac(node: NodeId, iface: u16) -> sund_packet::MacAddr {
    sund_packet::MacAddr([
        SUND_MAC_PREFIX[0],
        SUND_MAC_PREFIX[1],
        SUND_MAC_PREFIX[2],
        (node.0 >> 8) as u8,
        (node.0 & 0xFF) as u8,
        iface as u8,
    ])
}
