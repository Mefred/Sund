//! End-to-end integration test: two PCs ping through a switch.
//!
//! This is Sund milestone: "Demonstrate communication between two
//! simulated PCs through a switch" — the communication must emerge from
//! Ethernet switching, ARP, IPv4, and ICMP, not from any connectivity
//! shortcut.

use std::net::Ipv4Addr;
use std::time::Duration;

use sund_devices::ip_stack::IpInterface;
use sund_devices::Pc;
use sund_sim::{LinkConfig, Network};

fn configure_pc(pc: &mut Pc, ip: Ipv4Addr, mask: Ipv4Addr) {
    let iface = IpInterface {
        port: 0,
        name: "FastEthernet0".to_string(),
        mac: pc.stack.interface(0).unwrap().mac,
        ip: Some(ip),
        mask: Some(mask),
        admin_up: true,
        bandwidth_bps: 100_000_000,
        description: String::new(),
        counters: Default::default(),
    };
    pc.stack.set_interface(iface);
}

fn build_switch_topology() -> (Network, sund_core::NodeId, sund_core::NodeId, sund_core::NodeId) {
    let mut net = Network::new();
    let pc0 = net.add_node("PC0", |id, name| Box::new(Pc::new(id, name))).unwrap();
    let sw = net
        .add_node("SW0", |id, name| {
            Box::new(sund_devices::Switch::new(id, name, 8, 1))
        })
        .unwrap();
    let pc1 = net.add_node("PC1", |id, name| Box::new(Pc::new(id, name))).unwrap();
    net.connect((pc0, 0), (sw, 0), LinkConfig::ethernet(100_000_000))
        .unwrap();
    net.connect((sw, 1), (pc1, 0), LinkConfig::ethernet(100_000_000))
        .unwrap();
    (net, pc0, sw, pc1)
}

#[test]
fn two_pcs_ping_through_switch() {
    let (mut net, pc0, sw, pc1) = build_switch_topology();
    configure_pc(
        net.device_as_mut::<Pc>(pc0).unwrap(),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    configure_pc(
        net.device_as_mut::<Pc>(pc1).unwrap(),
        Ipv4Addr::new(192, 168, 1, 2),
        Ipv4Addr::new(255, 255, 255, 0),
    );

    // PC0 pings PC1 (the CLI would schedule this through the console).
    net.act_on_device(pc0, |dev, ctx| {
        let pc = dev.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.ping(ctx, Ipv4Addr::new(192, 168, 1, 2)).unwrap();
    });

    // Drive the simulation until everything settles.
    assert!(net.run_quiescent(100_000), "simulation did not go quiescent");

    let pc0_dev = net.device_as::<Pc>(pc0).unwrap();
    let outcome = pc0_dev
        .stack
        .last_outcome_for(Ipv4Addr::new(192, 168, 1, 2))
        .expect("ping outcome recorded");
    assert_eq!(outcome.sent, 4);
    assert_eq!(outcome.received, 4, "all four pings must succeed");
    assert!(outcome.rtt_min > Duration::ZERO, "RTTs are positive");

    // The switch must have learned both MACs.
    let sw_dev = net.device_as::<sund_devices::Switch>(sw).unwrap();
    assert_eq!(sw_dev.kernel.mac_table.len(), 2);

    // Communication emerged from real packet exchange.
    let stats = net.stats();
    assert!(stats.frames_tx >= 8, "ARP + ICMP exchanged: {stats:?}");
    assert_eq!(stats.frames_dropped, 0, "no drops: {stats:?}");

    // Determinism: an identical run must produce identical results.
    let (mut net2, pc0b, _swb, _pc1b) = build_switch_topology();
    configure_pc(
        net2.device_as_mut::<Pc>(pc0b).unwrap(),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    configure_pc(
        net2.device_as_mut::<Pc>(_pc1b).unwrap(),
        Ipv4Addr::new(192, 168, 1, 2),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    net2.act_on_device(pc0b, |dev, ctx| {
        let pc = dev.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.ping(ctx, Ipv4Addr::new(192, 168, 1, 2)).unwrap();
    });
    net2.run_quiescent(100_000);

    let outcome2 = net2
        .device_as::<Pc>(pc0b)
        .unwrap()
        .stack
        .last_outcome_for(Ipv4Addr::new(192, 168, 1, 2))
        .unwrap();
    assert_eq!(outcome.rtt_min, outcome2.rtt_min);
    assert_eq!(outcome.rtt_max, outcome2.rtt_max);
    assert_eq!(net.stats().events_processed, net2.stats().events_processed);
    assert_eq!(net.now(), net2.now());
}

#[test]
fn unknown_destination_produces_arp_failure_not_fake_success() {
    let (mut net, pc0, _sw, pc1) = build_switch_topology();
    configure_pc(
        net.device_as_mut::<Pc>(pc0).unwrap(),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    // PC1 has an IP but we ping a third address that exists nowhere.
    configure_pc(
        net.device_as_mut::<Pc>(pc1).unwrap(),
        Ipv4Addr::new(192, 168, 1, 2),
        Ipv4Addr::new(255, 255, 255, 0),
    );

    net.act_on_device(pc0, |dev, ctx| {
        let pc = dev.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.ping(ctx, Ipv4Addr::new(192, 168, 1, 99)).unwrap();
    });

    // ARP gives up after 3 requests (~3 s), the ping then times out.
    assert!(
        net.run_quiescent(1_000_000),
        "ARP failure path must still terminate"
    );
    let outcome = net
        .device_as::<Pc>(pc0)
        .unwrap()
        .stack
        .last_outcome_for(Ipv4Addr::new(192, 168, 1, 99))
        .expect("outcome recorded");
    assert_eq!(outcome.received, 0, "no fabricated replies");
    assert_eq!(outcome.sent, 4);
}

#[test]
fn disconnected_cable_yields_timeouts() {
    let (mut net, pc0, sw, pc1) = build_switch_topology();
    configure_pc(
        net.device_as_mut::<Pc>(pc0).unwrap(),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    configure_pc(
        net.device_as_mut::<Pc>(pc1).unwrap(),
        Ipv4Addr::new(192, 168, 1, 2),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    // Pull the cable between switch and PC1.
    net.disconnect(sw, 1);

    net.act_on_device(pc0, |dev, ctx| {
        let pc = dev.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.ping(ctx, Ipv4Addr::new(192, 168, 1, 2)).unwrap();
    });
    assert!(net.run_quiescent(1_000_000));
    let outcome = net
        .device_as::<Pc>(pc0)
        .unwrap()
        .stack
        .last_outcome_for(Ipv4Addr::new(192, 168, 1, 2))
        .expect("outcome recorded");
    assert_eq!(outcome.received, 0);
}
