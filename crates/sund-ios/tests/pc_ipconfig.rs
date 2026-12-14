//! CLI integration tests: PC console commands against a real network.

use std::net::Ipv4Addr;

use sund_devices::Pc;
use sund_ios::session::{CliHost, CliSession, Mode};
use sund_sim::Network;

struct MockHost<'a> {
    net: &'a mut Network,
    node: sund_core::NodeId,
    out: Vec<String>,
}

impl<'a> CliHost for MockHost<'a> {
    fn network(&mut self) -> &mut Network {
        self.net
    }
    fn node(&mut self) -> sund_core::NodeId {
        self.node
    }
    fn write_line(&mut self, line: &str) {
        self.out.push(line.to_string());
    }
}

fn pc_net() -> (Network, sund_core::NodeId) {
    let mut net = Network::new();
    let node = net
        .add_node("PC0", |id, name| Box::new(Pc::new(id, name)))
        .unwrap();
    (net, node)
}

#[test]
fn ipconfig_sets_address() {
    let (mut net, node) = pc_net();
    let mut host = MockHost {
        net: &mut net,
        node,
        out: Vec::new(),
    };
    let mut sess = CliSession::for_device(&mut host);
    assert_eq!(sess.mode(), Mode::PcConsole);

    sess.execute(&mut host, "ipconfig /ip 192.168.1.10 255.255.255.0");
    sess.execute(&mut host, "ipconfig /dg 192.168.1.254");
    if std::env::var("SUND_DEBUG").is_ok() {
        eprintln!("output: {:?}", host.out);
    }

    let pc = host.net.device_as::<Pc>(node).unwrap();
    let iface = pc.stack.interface(0).unwrap();
    assert_eq!(iface.ip, Some(Ipv4Addr::new(192, 168, 1, 10)));
    assert_eq!(iface.mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
    assert_eq!(pc.gateway(), Some(Ipv4Addr::new(192, 168, 1, 254)));
}

#[test]
fn ipconfig_rejects_bad_addresses() {
    let (mut net, node) = pc_net();
    let mut host = MockHost {
        net: &mut net,
        node,
        out: Vec::new(),
    };
    let mut sess = CliSession::for_device(&mut host);
    sess.execute(&mut host, "ipconfig /ip 192.168.1 255.255.255.0");
    // The invalid address fails validation and produces an error marker.
    assert!(
        host.out.iter().any(|l| l.contains("% Invalid input")),
        "expected an error line, got {:?}",
        host.out
    );
}
