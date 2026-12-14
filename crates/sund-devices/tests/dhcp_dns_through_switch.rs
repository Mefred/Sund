//! End-to-end DHCPv4 and DNS through an Ethernet switch.
//!
//! The exchange must emerge from real frame exchange: limited-broadcast
//! DISCOVER/OFFER/REQUEST/ACK, UDP service dispatch by port, ARP for the
//! later unicast DNS query, and deterministic state machines. No shortcut
//! is taken between the client and server stacks.

use std::net::Ipv4Addr;

use sund_core::NodeId;
use sund_devices::ip_stack::{DhcpServerLeases, IpInterface};
use sund_devices::{Pc, Router, Switch};
use sund_sim::{LinkConfig, Network};

const MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const ASSIGNED: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);

fn build() -> (Network, NodeId, NodeId, NodeId) {
    let mut net = Network::new();
    let pc = net
        .add_node("PC0", |id, name| Box::new(Pc::new(id, name)))
        .unwrap();
    let sw = net
        .add_node("SW0", |id, name| Box::new(Switch::new(id, name, 8, 1)))
        .unwrap();
    let srv = net
        .add_node("SRV0", |id, name| Box::new(Router::new(id, name, 1, 0)))
        .unwrap();
    net.connect((pc, 0), (sw, 0), LinkConfig::ethernet(100_000_000))
        .unwrap();
    net.connect((sw, 1), (srv, 0), LinkConfig::ethernet(100_000_000))
        .unwrap();
    (net, pc, sw, srv)
}

fn configure_server(net: &mut Network, srv: NodeId) {
    let router = net.device_as_mut::<Router>(srv).unwrap();
    let mac = router.stack.interface(0).unwrap().mac;
    router.stack.set_interface(IpInterface {
        port: 0,
        name: "GigabitEthernet0/0".to_string(),
        mac,
        ip: Some(GATEWAY),
        mask: Some(MASK),
        admin_up: true,
        bandwidth_bps: 1_000_000_000,
        description: String::new(),
        counters: Default::default(),
    });
    let pool = DhcpServerLeases::new(
        Ipv4Addr::new(192, 168, 1, 10),
        Ipv4Addr::new(192, 168, 1, 20),
        3600,
    )
    .unwrap()
    .with_mask(MASK)
    .with_gateway(GATEWAY)
    .with_dns(vec![GATEWAY]);
    router.stack.dhcp_pool = Some(pool);
    router
        .stack
        .dns_zone
        .insert("pc0.example", ASSIGNED)
        .unwrap();
}

fn start_dhcp(net: &mut Network, pc: NodeId) {
    net.act_on_device(pc, |device, ctx| {
        let pc = device.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.stack.dhcp_start(ctx, 0).expect("dhcp start");
    });
}

#[test]
fn dhcp_dora_and_dns_through_switch() {
    let (mut net, pc, _sw, srv) = build();
    configure_server(&mut net, srv);
    start_dhcp(&mut net, pc);
    assert!(net.run_quiescent(100_000), "DORA did not settle");

    // Client got a complete configuration and applied it to its interface.
    let client_outcome = net
        .device_as::<Pc>(pc)
        .unwrap()
        .stack
        .last_dhcp_result()
        .expect("DHCP result")
        .clone();
    let outcome = client_outcome.outcome.as_ref().expect("successful DORA");
    assert_eq!(outcome.ip, ASSIGNED);
    assert_eq!(outcome.mask, Some(MASK));
    assert_eq!(outcome.gateway, Some(GATEWAY));
    assert_eq!(outcome.dns, vec![GATEWAY]);
    assert_eq!(
        net.device_as::<Pc>(pc)
            .unwrap()
            .stack
            .interface(0)
            .unwrap()
            .ip,
        Some(ASSIGNED)
    );

    // Server binding was committed by REQUEST -> ACK (not left pending).
    let server = net.device_as::<Router>(srv).unwrap();
    let bindings = server
        .stack
        .dhcp_pool
        .as_ref()
        .unwrap()
        .bindings(net.now().as_duration().as_secs());
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].ip, ASSIGNED);
    assert!(!bindings[0].pending);

    // The switch learned both MACs from the broadcast exchange.
    let sw_dev = net.device_as::<Switch>(_sw).unwrap();
    assert_eq!(sw_dev.kernel.mac_table.len(), 2);

    // Now the client is numbered: DNS uses ARP + unicast UDP.
    net.act_on_device(pc, |device, ctx| {
        let pc = device.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.stack.dns_start(ctx, GATEWAY, "PC0.Example").unwrap();
    });
    assert!(net.run_quiescent(100_000), "DNS did not settle");

    let result = net
        .device_as::<Pc>(pc)
        .unwrap()
        .stack
        .last_dns_result_for("pc0.example")
        .expect("DNS result")
        .clone();
    assert!(!result.nxdomain);
    assert_eq!(result.error, None);
    assert_eq!(result.addresses, vec![ASSIGNED]);

    let stats = net.stats();
    assert!(
        stats.frames_tx >= 8,
        "DORA + ARP + DNS should exchange frames: {stats:?}"
    );

    // Determinism: the same run must produce identical results and timing.
    let (mut net2, pc2, _sw2, srv2) = build();
    configure_server(&mut net2, srv2);
    start_dhcp(&mut net2, pc2);
    assert!(net2.run_quiescent(100_000));
    net2.act_on_device(pc2, |device, ctx| {
        let pc = device.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.stack.dns_start(ctx, GATEWAY, "PC0.Example").unwrap();
    });
    assert!(net2.run_quiescent(100_000));
    let result2 = net2
        .device_as::<Pc>(pc2)
        .unwrap()
        .stack
        .last_dns_result_for("pc0.example")
        .unwrap();
    assert_eq!(result.addresses, result2.addresses);
    assert_eq!(stats.events_processed, net2.stats().events_processed);
    assert_eq!(net.now(), net2.now());
}

#[test]
fn dns_nxdomain_and_missing_server_are_reported() {
    let (mut net, pc, _sw, srv) = build();
    configure_server(&mut net, srv);
    start_dhcp(&mut net, pc);
    assert!(net.run_quiescent(100_000));

    // Known server, unknown name -> authoritative NXDOMAIN.
    net.act_on_device(pc, |device, ctx| {
        let pc = device.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.stack.dns_start(ctx, GATEWAY, "missing.local").unwrap();
    });
    assert!(net.run_quiescent(100_000));
    let nx = net
        .device_as::<Pc>(pc)
        .unwrap()
        .stack
        .last_dns_result_for("missing.local")
        .expect("NXDOMAIN result");
    assert!(nx.nxdomain);
    assert!(nx.addresses.is_empty());

    // No server at 192.168.1.99 -> bounded timeout, still quiescent.
    net.act_on_device(pc, |device, ctx| {
        let pc = device.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.stack
            .dns_start(ctx, Ipv4Addr::new(192, 168, 1, 99), "pc0.example")
            .unwrap();
    });
    assert!(net.run_quiescent(100_000));
    let failed = net
        .device_as::<Pc>(pc)
        .unwrap()
        .stack
        .last_dns_result_for("pc0.example")
        .expect("timeout result");
    assert!(failed.error.is_some());
}

#[test]
fn dhcp_without_a_server_times_out_but_terminates() {
    let mut net = Network::new();
    let pc = net
        .add_node("PC0", |id, name| Box::new(Pc::new(id, name)))
        .unwrap();
    start_dhcp(&mut net, pc);
    assert!(net.run_quiescent(100_000), "failed DHCP must still settle");
    let result = net
        .device_as::<Pc>(pc)
        .unwrap()
        .stack
        .last_dhcp_result()
        .expect("DHCP result");
    assert!(result.outcome.is_none());
    assert!(result.error.is_some());
}
