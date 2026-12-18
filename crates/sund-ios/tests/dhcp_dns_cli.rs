//! CLI integration tests: IOS-style DHCP/DNS service configuration and
//! PC console `ipconfig /dhcp` / `nslookup`, against a real switched
//! network. Nothing is configured outside the interpreter path.

use std::net::Ipv4Addr;

use sund_devices::{Pc, Router, Switch};
use sund_ios::session::{CliHost, CliSession, Mode};
use sund_sim::{LinkConfig, Network};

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

fn build() -> (Network, sund_core::NodeId, sund_core::NodeId) {
    let mut net = Network::new();
    let pc = net
        .add_node("PC0", |id, name| Box::new(Pc::new(id, name)))
        .unwrap();
    let sw = net
        .add_node("SW0", |id, name| Box::new(Switch::new(id, name, 4, 0)))
        .unwrap();
    let router = net
        .add_node("R0", |id, name| Box::new(Router::new(id, name, 1, 0)))
        .unwrap();
    net.connect((pc, 0), (sw, 0), LinkConfig::ethernet(100_000_000))
        .unwrap();
    net.connect((sw, 1), (router, 0), LinkConfig::ethernet(1_000_000_000))
        .unwrap();
    (net, pc, router)
}

#[test]
fn dhcp_pool_and_dns_server_work_through_the_console() {
    let (mut net, pc, router) = build();
    let config = [
        "enable",
        "configure terminal",
        "interface Gig0/0",
        "ip address 192.168.1.1 255.255.255.0",
        "no shutdown",
        "exit",
        "ip dhcp pool LAN",
        "network 192.168.1.0 255.255.255.0",
        "default-router 192.168.1.1",
        "dns-server 192.168.1.1",
        "lease 1",
        "exit",
        "ip host gateway.example 192.168.1.1",
        "ip host pc0.example 192.168.1.2",
        "end",
    ];
    {
        let mut host = MockHost {
            net: &mut net,
            node: router,
            out: Vec::new(),
        };
        let mut sess = CliSession::for_device(&mut host);
        for line in config {
            sess.execute(&mut host, line);
        }
        assert!(
            !host.out.iter().any(|l| l.starts_with('%')),
            "router config rejected: {:?}",
            host.out
        );
        assert_eq!(sess.mode(), Mode::PrivExec);
    }

    {
        let mut host = MockHost {
            net: &mut net,
            node: pc,
            out: Vec::new(),
        };
        let mut sess = CliSession::for_device(&mut host);
        sess.execute(&mut host, "ipconfig /dhcp");
        assert!(
            host.out.iter().any(|l| l.contains("DHCP assigned")),
            "DHCP output missing: {:?}",
            host.out
        );
        host.out.clear();
        sess.execute(&mut host, "ping gateway.example");
        assert!(
            host.out.iter().any(|l| l.contains("Received = 4")),
            "{:?}",
            host.out
        );
        host.out.clear();
        sess.execute(&mut host, "ping missing.example");
        assert!(
            host.out.len() == 1 && host.out[0].starts_with('%'),
            "{:?}",
            host.out
        );
        sess.execute(&mut host, "nslookup pc0.example");
        assert!(
            host.out.iter().any(|l| l.contains("Address: 192.168.1.2")),
            "DNS output missing: {:?}",
            host.out
        );
    }

    let pc_dev = net.device_as::<Pc>(pc).unwrap();
    assert_eq!(
        pc_dev.stack.interface(0).unwrap().ip,
        Some(Ipv4Addr::new(192, 168, 1, 2))
    );
    // The advertised DNS server is installed for later nslookups.
    assert_eq!(pc_dev.dns_server, Some(Ipv4Addr::new(192, 168, 1, 1)));
    // The pool skipped the router's own .1 address.
    assert_eq!(
        pc_dev
            .stack
            .last_dhcp_result()
            .unwrap()
            .outcome
            .as_ref()
            .unwrap()
            .ip,
        Ipv4Addr::new(192, 168, 1, 2)
    );
}

#[test]
fn running_config_preserves_dhcp_and_dns_services() {
    let (mut net, _pc, router) = build();
    let lines = [
        "enable",
        "configure terminal",
        "interface Gig0/0",
        "ip address 192.168.1.1 255.255.255.0",
        "no shutdown",
        "exit",
        "ip dhcp pool LAN",
        "network 192.168.1.0 255.255.255.0",
        "default-router 192.168.1.1",
        "dns-server 192.168.1.1",
        "lease 1",
        "exit",
        "ip host pc0.example 192.168.1.2",
    ];
    {
        let mut host = MockHost {
            net: &mut net,
            node: router,
            out: Vec::new(),
        };
        let mut sess = CliSession::for_device(&mut host);
        for line in lines {
            sess.execute(&mut host, line);
        }
    }
    let saved = net
        .device_as::<Router>(router)
        .unwrap()
        .running_config()
        .join("\n");
    assert!(saved.contains("ip dhcp pool LAN"), "{saved}");
    assert!(
        saved.contains(" network 192.168.1.0 255.255.255.0"),
        "{saved}"
    );
    assert!(saved.contains(" default-router 192.168.1.1"), "{saved}");
    assert!(saved.contains(" dns-server 192.168.1.1"), "{saved}");
    assert!(saved.contains("ip host pc0.example 192.168.1.2"), "{saved}");

    // Applying the generated configuration to a fresh router succeeds and
    // recreates the same services.
    let (mut net2, _pc2, router2) = build();
    {
        let mut host = MockHost {
            net: &mut net2,
            node: router2,
            out: Vec::new(),
        };
        let mut sess = CliSession::in_mode(Mode::GlobalConfig);
        sess.set_apply_mode(true);
        for line in saved.lines().filter(|l| !l.starts_with("hostname ")) {
            sess.execute_apply(&mut host, line);
        }
        assert!(
            !host.out.iter().any(|l| l.starts_with('%')),
            "generated config rejected: {:?}",
            host.out
        );
    }
    let r = net2.device_as::<Router>(router2).unwrap();
    assert!(r.stack.dhcp_pool.is_some());
    assert_eq!(r.stack.dhcp_pool_name.as_deref(), Some("LAN"));
    assert_eq!(
        r.stack.dns_zone.resolve("pc0.example"),
        Some(vec![Ipv4Addr::new(192, 168, 1, 2)])
    );
}
