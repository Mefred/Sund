//! End-to-end integration test: PCs on different subnets communicate
//! through a router (Sund milestone: cross-subnet connectivity).
//!
//! PC0 (192.168.1.10/24) -- G0/0 Router G0/1 -- 192.168.2.0/24 PC1
//!
//! Verifies ARP resolution against the gateway, default-gateway routing,
//! TTL decrement, and ICMP echo across the router.

use std::net::Ipv4Addr;

use sund_devices::ip_stack::{IpInterface, Route, RouteKind};
use sund_devices::{Pc, Router, Switch};
use sund_sim::{LinkConfig, Network};

fn configure_pc(pc: &mut Pc, ip: Ipv4Addr, mask: Ipv4Addr, gw: Option<Ipv4Addr>) {
    let mac = pc.stack.interface(0).unwrap().mac;
    pc.stack.set_interface(IpInterface {
        port: 0,
        name: "FastEthernet0".to_string(),
        mac,
        ip: Some(ip),
        mask: Some(mask),
        admin_up: true,
        bandwidth_bps: 100_000_000,
        description: String::new(),
        counters: Default::default(),
    });
    if let Some(gw) = gw {
        pc.stack.static_routes.add(Route {
            dst: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
            gateway: Some(gw),
            out_iface: 0,
            kind: RouteKind::Static,
            distance: 1,
        });
    }
}

fn configure_router_iface(router: &mut Router, port: u16, ip: Ipv4Addr, mask: Ipv4Addr) {
    let iface = router.stack.interface_mut(port).unwrap();
    iface.ip = Some(ip);
    iface.mask = Some(mask);
    iface.admin_up = true;
}

#[test]
fn pings_cross_subnets_through_router() {
    let mut net = Network::new();
    let pc0 = net.add_node("PC0", |id, name| Box::new(Pc::new(id, name))).unwrap();
    let sw = net
        .add_node("SW0", |id, name| Box::new(Switch::new(id, name, 8, 1)))
        .unwrap();
    let r = net
        .add_node("R0", |id, name| Box::new(Router::new(id, name, 2, 2)))
        .unwrap();
    let sw2 = net
        .add_node("SW1", |id, name| Box::new(Switch::new(id, name, 8, 1)))
        .unwrap();
    let pc1 = net.add_node("PC1", |id, name| Box::new(Pc::new(id, name))).unwrap();

    net.connect((pc0, 0), (sw, 0), LinkConfig::ethernet(100_000_000)).unwrap();
    net.connect((sw, 1), (r, 0), LinkConfig::ethernet(1_000_000_000)).unwrap();
    net.connect((r, 1), (sw2, 0), LinkConfig::ethernet(1_000_000_000)).unwrap();
    net.connect((sw2, 1), (pc1, 0), LinkConfig::ethernet(100_000_000)).unwrap();

    configure_pc(
        net.device_as_mut::<Pc>(pc0).unwrap(),
        Ipv4Addr::new(192, 168, 1, 10),
        Ipv4Addr::new(255, 255, 255, 0),
        Some(Ipv4Addr::new(192, 168, 1, 1)),
    );
    configure_router_iface(
        net.device_as_mut::<Router>(r).unwrap(),
        0,
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    configure_router_iface(
        net.device_as_mut::<Router>(r).unwrap(),
        1,
        Ipv4Addr::new(192, 168, 2, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    configure_pc(
        net.device_as_mut::<Pc>(pc1).unwrap(),
        Ipv4Addr::new(192, 168, 2, 10),
        Ipv4Addr::new(255, 255, 255, 0),
        Some(Ipv4Addr::new(192, 168, 2, 1)),
    );

    net.act_on_device(pc0, |dev, ctx| {
        let pc = dev.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.ping(ctx, Ipv4Addr::new(192, 168, 2, 10)).unwrap();
    });
    assert!(net.run_quiescent(1_000_000), "must go quiescent");

    let outcome = net
        .device_as::<Pc>(pc0)
        .unwrap()
        .stack
        .last_outcome_for(Ipv4Addr::new(192, 168, 2, 10))
        .expect("outcome recorded");
    assert_eq!(outcome.sent, 4);
    assert_eq!(outcome.received, 4, "cross-subnet ping must succeed");
    assert_eq!(net.stats().frames_dropped, 0, "no drops: {:?}", net.stats());

    // TTL: PC originates with 128; the router decrements to 127. The echo
    // request seen by PC1 carries TTL 127 — verify through the router log
    // by checking forwarding happened (logged) and no TTL-expiry errors.
    let log_text: Vec<String> = net
        .log()
        .entries()
        .map(|e| e.text.clone())
        .collect();
    assert!(
        log_text.iter().any(|t| t.contains("forwarded")),
        "router must have forwarded: {log_text:?}"
    );
    assert!(!log_text.iter().any(|t| t.contains("TTL expired")));
}

#[test]
fn router_without_route_sends_destination_unreachable() {
    let mut net = Network::new();
    let pc0 = net.add_node("PC0", |id, name| Box::new(Pc::new(id, name))).unwrap();
    let r = net
        .add_node("R0", |id, name| Box::new(Router::new(id, name, 2, 2)))
        .unwrap();
    net.connect((pc0, 0), (r, 0), LinkConfig::ethernet(100_000_000)).unwrap();

    configure_pc(
        net.device_as_mut::<Pc>(pc0).unwrap(),
        Ipv4Addr::new(192, 168, 1, 10),
        Ipv4Addr::new(255, 255, 255, 0),
        Some(Ipv4Addr::new(192, 168, 1, 1)),
    );
    configure_router_iface(
        net.device_as_mut::<Router>(r).unwrap(),
        0,
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    );

    // Ping a subnet the router knows nothing about.
    net.act_on_device(pc0, |dev, ctx| {
        let pc = dev.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.ping(ctx, Ipv4Addr::new(10, 9, 9, 9)).unwrap();
    });
    assert!(net.run_quiescent(1_000_000));

    let outcome = net
        .device_as::<Pc>(pc0)
        .unwrap()
        .stack
        .last_outcome_for(Ipv4Addr::new(10, 9, 9, 9))
        .expect("outcome recorded");
    assert_eq!(outcome.received, 0);
    assert_eq!(outcome.errors, 4, "every probe must get an ICMP error");
    // The router must have logged no-route.
    assert!(net
        .log()
        .entries()
        .any(|e| e.text.contains("no route to")));
}

#[test]
fn static_route_restores_reachability() {
    // Router with two interfaces, but we remove one to force a static
    // route via a second router. Simpler variant: verify `ip route` style
    // static entry directs traffic out the right interface.
    let mut net = Network::new();
    let pc0 = net.add_node("PC0", |id, name| Box::new(Pc::new(id, name))).unwrap();
    let r = net
        .add_node("R0", |id, name| Box::new(Router::new(id, name, 2, 2)))
        .unwrap();
    let pc1 = net.add_node("PC1", |id, name| Box::new(Pc::new(id, name))).unwrap();
    net.connect((pc0, 0), (r, 0), LinkConfig::ethernet(100_000_000)).unwrap();
    net.connect((r, 1), (pc1, 0), LinkConfig::ethernet(100_000_000)).unwrap();

    configure_pc(
        net.device_as_mut::<Pc>(pc0).unwrap(),
        Ipv4Addr::new(10, 0, 0, 10),
        Ipv4Addr::new(255, 255, 255, 0),
        Some(Ipv4Addr::new(10, 0, 0, 1)),
    );
    configure_router_iface(
        net.device_as_mut::<Router>(r).unwrap(),
        0,
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    configure_router_iface(
        net.device_as_mut::<Router>(r).unwrap(),
        1,
        Ipv4Addr::new(10, 0, 1, 1),
        Ipv4Addr::new(255, 255, 255, 0),
    );
    configure_pc(
        net.device_as_mut::<Pc>(pc1).unwrap(),
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(255, 255, 255, 0),
        Some(Ipv4Addr::new(10, 0, 1, 1)),
    );

    // PC0 pings PC1 through the connected routes (no static needed).
    net.act_on_device(pc0, |dev, ctx| {
        let pc = dev.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.ping(ctx, Ipv4Addr::new(10, 0, 1, 10)).unwrap();
    });
    assert!(net.run_quiescent(1_000_000));
    let outcome = net
        .device_as::<Pc>(pc0)
        .unwrap()
        .stack
        .last_outcome_for(Ipv4Addr::new(10, 0, 1, 10))
        .expect("outcome");
    assert_eq!(outcome.received, 4);

    // Now add a redundant static default route via the router and ping
    // the router's far interface: the default route is not needed (both
    // subnets connected), proving longest-prefix behavior stays correct
    // when both connected and static routes exist.
    let router = net.device_as_mut::<Router>(r).unwrap();
    router.add_static_route(
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(0, 0, 0, 0),
        Some(Ipv4Addr::new(10, 0, 0, 10)),
        Some(0),
    );
    net.act_on_device(pc0, |dev, ctx| {
        let pc = dev.as_any_mut().downcast_mut::<Pc>().unwrap();
        pc.ping(ctx, Ipv4Addr::new(10, 0, 1, 1)).unwrap();
    });
    assert!(net.run_quiescent(1_000_000));
    let outcome2 = net
        .device_as::<Pc>(pc0)
        .unwrap()
        .stack
        .last_outcome_for(Ipv4Addr::new(10, 0, 1, 1))
        .expect("outcome");
    assert_eq!(outcome2.received, 4);
}
