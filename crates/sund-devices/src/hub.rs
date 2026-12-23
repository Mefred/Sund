//! A fixed-speed unmanaged repeater. The scheduler owns shared carrier arbitration.
use std::any::Any;
use sund_core::NodeId;
use sund_packet::Frame;
use sund_sim::{
    NetCtx,
    device::{Device, DeviceTimerId, PortDesc, PortState, PortType},
    link::Ethernet,
};
#[derive(Clone)]
pub struct Hub {
    node: NodeId,
    name: String,
    ports: Vec<PortDesc>,
}
impl Hub {
    pub fn new(node: NodeId, name: String) -> Self {
        Self {
            node,
            name,
            ports: (1..=8)
                .map(|i| PortDesc {
                    name: format!("FastEthernet0/{i}"),
                    default_bandwidth_bps: 100_000_000,
                    port_type: PortType::Ethernet,
                })
                .collect(),
        }
    }
}
impl Device for Hub {
    fn is_repeater(&self) -> bool {
        true
    }
    fn node(&self) -> NodeId {
        self.node
    }
    fn name(&self) -> &str {
        &self.name
    }
    fn kind_name(&self) -> &'static str {
        "Hub"
    }
    fn ports(&self) -> &[PortDesc] {
        &self.ports
    }
    fn ethernet(&self, _: u16) -> Ethernet {
        Ethernet {
            speed: Some(100_000_000),
            half: Some(true),
            mtu: None,
        }
    }
    fn port_state(&self, _: u16) -> PortState {
        PortState::Up
    }
    fn handle_frame(&mut self, _: &mut NetCtx, _: u16, _: Frame) {}
    fn handle_timer(&mut self, _: &mut NetCtx, _: DeviceTimerId) {}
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
