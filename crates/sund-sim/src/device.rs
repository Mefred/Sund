//! The device abstraction and scheduler event payloads.

use sund_core::{NodeId, PortId};
use sund_packet::Frame;

use std::any::Any;
use std::time::Duration;

use crate::context::NetCtx;

/// Identifies a device-local timer. Devices own their timer kinds (see
/// `sund-devices` for the allocated constants); `aux` carries a per-timer
/// discriminator such as a cache slot or session id.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct DeviceTimerId {
    /// Device-defined timer kind.
    pub kind: u16,
    /// Device-defined auxiliary value (session id, slot, ...).
    pub aux: u32,
}

impl DeviceTimerId {
    /// Creates a timer id.
    pub const fn new(kind: u16, aux: u32) -> Self {
        DeviceTimerId { kind, aux }
    }
}

/// Events carried by the simulation scheduler.
#[derive(Clone, Debug)]
pub enum SimEvent {
    /// A frame has been fully received at `port` (store-and-forward: the
    /// complete frame is in the receiver before this event fires).
    FrameArrived {
        link: u32,
        port: PortId,
        frame: Frame,
    },
    /// Internal: a link direction finished serializing and may start the
    /// next queued frame.
    LinkTxDone { link: u32, end: u8 },
    /// Resolve competing transmissions after the carrier sensing window.
    Carrier { link: u32 },
    /// A device timer fired.
    Timer { node: NodeId, timer: DeviceTimerId },
}

/// Operational state of a port, as shown by the device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortState {
    /// Administratively and operationally up.
    Up,
    /// Administratively down (`shutdown`).
    AdminDown,
    /// Administratively up but no carrier (nothing plugged / link down).
    Down,
}

impl PortState {
    /// Short two-word status in IOS style.
    pub fn ios_status(self) -> (&'static str, &'static str) {
        match self {
            PortState::Up => ("up", "up"),
            PortState::AdminDown => ("administratively down", "down"),
            PortState::Down => ("up", "down"),
        }
    }
}

/// Static description of one device port.
#[derive(Clone, Debug)]
pub struct PortDesc {
    /// Port name in IOS style, e.g. `FastEthernet0/1`.
    pub name: String,
    /// Default bandwidth in bits per second.
    pub default_bandwidth_bps: u64,
    /// Layer capability of the port.
    pub port_type: PortType,
}

/// What a port can do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PortType {
    /// Ethernet port (10/100).
    Ethernet,
    /// Gigabit Ethernet port.
    GigabitEthernet,
    /// Serial WAN port.
    Serial,
    /// Console (never carries network frames).
    Console,
}

impl PortType {
    /// IOS-style short prefix used in interface names.
    pub const fn short_name(self) -> &'static str {
        match self {
            PortType::Ethernet => "Ethernet",
            PortType::GigabitEthernet => "GigabitEthernet",
            PortType::Serial => "Serial",
            PortType::Console => "Console",
        }
    }
}

/// Every simulated device implements this trait.
///
/// Devices are passive: the [`Network`](crate::Network) calls them when a
/// frame has fully arrived on one of their ports or when one of their
/// timers fires. All interaction with the rest of the simulation goes
/// through [`NetCtx`].
pub trait Device {
    fn is_repeater(&self) -> bool {
        false
    }
    /// Whether this endpoint participates in bridge control on point-to-point links.
    fn is_bridge(&self) -> bool {
        false
    }
    /// Physical bridge adjacency only. Election information travels in frames.
    fn bridge_link(&mut self, _ctx: &mut NetCtx, _port: u16, _connected: bool) {}
    /// Physical attachment changed, including links with non-bridge endpoints.
    fn cable_changed(&mut self, _port: u16, _connected: bool) {}

    /// The node this device is bound to.
    fn node(&self) -> NodeId;

    /// Display name (unique within a network).
    fn name(&self) -> &str;

    /// Device class name for display, e.g. `"Switch"`, `"Router"`, `"PC"`.
    fn kind_name(&self) -> &'static str;

    /// The device's ports, in index order.
    fn ports(&self) -> &[PortDesc];

    /// Configured Ethernet settings used during link negotiation.
    fn ethernet(&self, _port: u16) -> crate::link::Ethernet {
        Default::default()
    }
    /// Current operational state of a port.
    fn port_state(&self, port: u16) -> PortState;

    /// A frame has fully arrived on `port`.
    fn handle_frame(&mut self, ctx: &mut NetCtx, port: u16, frame: Frame);

    /// A device timer fired.
    fn handle_timer(&mut self, ctx: &mut NetCtx, timer: DeviceTimerId);

    /// Clones the device (used for snapshots).
    fn clone_box(&self) -> Box<dyn Device>;

    /// Downcast support for CLI/GUI frontends.
    fn as_any(&self) -> &dyn Any;

    /// Mutable downcast support for CLI/GUI frontends.
    fn as_any_mut(&mut self) -> &mut dyn Any;

    /// Internal: placeholder devices must never receive events.
    fn is_placeholder(&self) -> bool {
        false
    }
}

/// Schedules a device timer relative to now.
pub fn schedule_timer(
    ctx: &mut NetCtx,
    delay: Duration,
    timer: DeviceTimerId,
) -> sund_core::EventHandle {
    ctx.schedule_timer(delay, timer)
}
