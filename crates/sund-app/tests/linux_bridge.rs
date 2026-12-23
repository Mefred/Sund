//! Exchange actual 802.1D frames with a kernel bridge in a private network namespace.
#![cfg(target_os = "linux")]
use std::{
    any::Any,
    io::{Read, Write},
    process::{Command, Stdio},
    time::Duration,
};
use sund_core::NodeId;
use sund_devices::Switch;
use sund_packet::{EtherType, Frame};
use sund_sim::{
    NetCtx, Network,
    device::{Device, DeviceTimerId, PortDesc, PortState},
    link::LinkConfig,
};

#[derive(Clone)]
struct Tap {
    port: PortDesc,
    node: NodeId,
    captured: Option<Frame>,
}
impl Device for Tap {
    fn is_bridge(&self) -> bool {
        true
    }
    fn node(&self) -> NodeId {
        self.node
    }
    fn name(&self) -> &str {
        "tap"
    }
    fn kind_name(&self) -> &'static str {
        "Tap"
    }
    fn ports(&self) -> &[PortDesc] {
        std::slice::from_ref(&self.port)
    }
    fn port_state(&self, _: u16) -> PortState {
        PortState::Up
    }
    fn handle_frame(&mut self, _: &mut NetCtx, _: u16, f: Frame) {
        if f.ethertype == EtherType::Other(38) {
            self.captured = Some(f);
        }
    }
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

#[test]
#[ignore = "requires Linux user and network namespaces, iproute2 and Python 3"]
fn linux_and_sund_exchange_root_elections() {
    for (rapid, pv, mst) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, false),
        (true, false, true),
    ] {
        run_peer(rapid, pv, mst);
    }
}
fn run_peer(rapid: bool, pv: bool, mst: bool) {
    let mut net = Network::new();
    let sw = net
        .add_node("Sund", |id, n| Box::new(Switch::new(id, n, 1, 0)))
        .unwrap();
    let tree = &mut net.device_as_mut::<Switch>(sw).unwrap().kernel.tree;
    if mst {
        tree.enable_mst()
    } else {
        tree.set_mode(rapid, pv)
    }
    let port = net.device_as::<Switch>(sw).unwrap().ports()[0].clone();
    let tap = net
        .add_node("tap", |node, _| {
            Box::new(Tap {
                node,
                port,
                captured: None,
            })
        })
        .unwrap();
    net.connect((sw, 0), (tap, 0), LinkConfig::ethernet(100_000_000))
        .unwrap();
    let mut child = Command::new("unshare")
        .args(["-Urn", "python3", "-c", include_str!("linux_peer.py")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut initial = [0; 52];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut initial)
        .unwrap();
    net.transmit_as(tap, 0, Frame::decode(&initial).unwrap());
    assert!(net.run_bounded(Duration::from_secs(4), 500));
    let local = net
        .device_as::<Switch>(sw)
        .unwrap()
        .kernel
        .tree
        .root
        .unwrap();
    let frame = net
        .device_as::<Tap>(tap)
        .unwrap()
        .captured
        .as_ref()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&frame.encode())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let peer = Frame::decode(&out.stdout).unwrap();
    net.transmit_as(tap, 0, peer);
    assert!(net.run_bounded(Duration::from_secs(4), 500));
    let tree = &net.device_as::<Switch>(sw).unwrap().kernel.tree;
    assert_eq!(tree.root, Some(0x100002000000000a));
    assert_eq!(tree.cost, 19);
    // Loss of the remote bridge's advertisements must restore local root status.
    assert!(net.run_bounded(Duration::from_secs(45), 500));
    assert_eq!(
        net.device_as::<Switch>(sw).unwrap().kernel.tree.root,
        Some(local)
    );
}
