use std::{net::Ipv4Addr as Ip, time::Duration};
use sund_core::NodeId;
use sund_devices::{RouteKind, Router};
use sund_sim::{LinkConfig, Network};
fn triangle() -> Network {
    let mut n = Network::new();
    for r in 0..3u8 {
        let node = n
            .add_node(format!("R{r}"), |i, name| {
                Box::new(Router::new(i, name, 3, 0))
            })
            .unwrap();
        n.act_on_device(node, |d, c| {
            let s = &mut d.as_any_mut().downcast_mut::<Router>().unwrap().stack;
            for (i, ip) in [
                Ip::new(10, r, 0, 1),
                Ip::new(10, (r + 2) % 3, 0, 2),
                Ip::new(172, 16, r, 1),
            ]
            .into_iter()
            .enumerate()
            {
                let p = s.interface_mut(i as u16).unwrap();
                p.ip = Some(ip);
                p.mask = Some(Ip::new(255, 255, 255, 0));
                p.admin_up = true;
            }
            s.start_ospf(c, 1);
            s.ospf
                .as_mut()
                .unwrap()
                .networks
                .insert((Ip::UNSPECIFIED, Ip::BROADCAST), 0);
        });
    }
    for r in 0..3 {
        n.connect(
            (NodeId(r), 0),
            (NodeId((r + 1) % 3), 1),
            LinkConfig::ethernet(100000000),
        )
        .unwrap();
    }
    n
}
fn step(n: &mut Network, t: u64) {
    assert!(n.run_bounded(Duration::from_secs(t), 10000));
}
fn path(n: &Network) -> Option<(u16, u32)> {
    let s = &n.device_as::<Router>(NodeId(0)).unwrap().stack;
    let r = s.lookup_route(Ip::new(172, 16, 2, 50))?;
    assert_eq!(r.kind, RouteKind::Ospf);
    Some((r.out_iface, s.ospf.as_ref()?.cost(r.dst, r.mask)?))
}
#[test]
fn cost_failover_and_repair() {
    let mut n = triangle();
    assert_eq!(path(&n), None);
    step(&mut n, 6);
    assert_eq!(path(&n), Some((1, 2)));
    let baseline = n.snapshot();
    n.device_as_mut::<Router>(NodeId(0))
        .unwrap()
        .stack
        .ospf
        .as_mut()
        .unwrap()
        .costs
        .insert(1, 50);
    step(&mut n, 3);
    assert_eq!(path(&n), Some((0, 3)));
    n.restore(baseline);
    n.disconnect(NodeId(0), 1).unwrap();
    step(&mut n, 20);
    assert_eq!(path(&n), Some((1, 2)));
    step(&mut n, 30);
    assert_eq!(path(&n), Some((0, 3)));
    n.connect(
        (NodeId(0), 1),
        (NodeId(2), 0),
        LinkConfig::ethernet(100000000),
    )
    .unwrap();
    step(&mut n, 18);
    assert_eq!(path(&n), Some((1, 2)));
}
#[test]
fn area_mismatch_prevents_adjacency() {
    let mut n = triangle();
    *n.device_as_mut::<Router>(NodeId(2))
        .unwrap()
        .stack
        .ospf
        .as_mut()
        .unwrap()
        .networks
        .values_mut()
        .next()
        .unwrap() = 1;
    step(&mut n, 65);
    assert_eq!(path(&n), None);
    assert!(
        n.device_as::<Router>(NodeId(2))
            .unwrap()
            .stack
            .ospf
            .as_ref()
            .unwrap()
            .neighbors
            .is_empty()
    );
}

#[test]
fn changing_area_discards_old_database() {
    let mut n = triangle();
    step(&mut n, 10);
    assert!(path(&n).is_some());
    *n.device_as_mut::<Router>(NodeId(0))
        .unwrap()
        .stack
        .ospf
        .as_mut()
        .unwrap()
        .networks
        .values_mut()
        .next()
        .unwrap() = 1;
    step(&mut n, 2);
    assert!(path(&n).is_none());
}
