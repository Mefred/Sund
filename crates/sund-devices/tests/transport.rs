use std::{
    net::{Ipv4Addr as Ip, SocketAddrV4 as Addr},
    time::Duration,
};
use sund_core::NodeId;
use sund_devices::{IpStack, Pc, Route, RouteKind, Router};
use sund_packet::ipv4::{Ipv4Packet, Ipv4Protocol};
use sund_sim::{LinkConfig, NetCtx, Network};

const A: Ip = Ip::new(10, 0, 0, 2);
const B: Ip = Ip::new(10, 0, 1, 2);
fn lab() -> Network {
    let mut n = Network::new();
    let r = n
        .add_node("R", |i, name| Box::new(Router::new(i, name, 2, 0)))
        .unwrap();
    for (i, ip) in [A, B].into_iter().enumerate() {
        let id = n
            .add_node(format!("PC{i}"), |i, name| Box::new(Pc::new(i, name)))
            .unwrap();
        let gw = Ip::new(10, 0, i as u8, 1);
        let mask = Ip::new(255, 255, 255, 0);
        let s = &mut n.device_as_mut::<Pc>(id).unwrap().stack;
        let p = s.interface_mut(0).unwrap();
        p.ip = Some(ip);
        p.mask = Some(mask);
        p.admin_up = true;
        s.static_routes.add(Route {
            dst: Ip::UNSPECIFIED,
            mask: Ip::UNSPECIFIED,
            gateway: Some(gw),
            kind: RouteKind::Static,
            distance: 1,
            out_iface: 0,
        });
        let p = n
            .device_as_mut::<Router>(r)
            .unwrap()
            .stack
            .interface_mut(i as u16)
            .unwrap();
        p.ip = Some(gw);
        p.mask = Some(mask);
        p.admin_up = true;
        n.connect((id, 0), (r, i as u16), LinkConfig::ethernet(100000000))
            .unwrap();
    }
    n
}
fn pc<T>(n: &mut Network, i: u32, f: impl FnOnce(&mut IpStack, &mut NetCtx) -> T) -> T {
    n.act_on_device(NodeId(i), |d, c| {
        f(&mut d.as_any_mut().downcast_mut::<Pc>().unwrap().stack, c)
    })
    .unwrap()
}
fn run(n: &mut Network, ms: u64) {
    assert!(n.run_bounded(Duration::from_millis(ms), 50000));
}
#[test]
fn routed_udp_echo_fragmentation_and_pmtu() {
    let mut n = lab();
    n.device_as_mut::<Router>(NodeId(0))
        .unwrap()
        .stack
        .set_mtu(1, 400)
        .unwrap();
    let server = pc(&mut n, 2, |s, _| s.udp_echo(Addr::new(B, 7)).unwrap());
    let addr = pc(&mut n, 1, |s, c| {
        let a = s.udp_bind(Addr::new(A, 0)).unwrap();
        assert!(s.udp_bind(a).is_err());
        s.udp_connect(a, Some(server)).unwrap();
        s.udp_send_to(c, a, None, vec![42; 3401]).unwrap();
        a
    });
    run(&mut n, 100);
    pc(&mut n, 1, |s, c| {
        let d = s.udp_recv_from(addr).unwrap();
        assert_eq!(d.source, server);
        assert_eq!(d.payload, vec![42; 3401]);
        assert!(s.udp_close(addr));
        let p = Ipv4Packet::new(A, B, Ipv4Protocol::Udp, vec![0; 900]);
        s.send_packet(c, p).unwrap();
    });
    run(&mut n, 100);
    pc(&mut n, 1, |s, c| {
        assert_eq!(s.path_mtu(B, c.now().as_duration()), Some(400));
        assert_eq!(s.path_mtu(B, Duration::from_secs(610)), Some(1500));
    });
}
#[test]
fn reordered_fragments_duplicates_overlap_and_expiry() {
    let mut n = lab();
    let addr = Addr::new(B, 9000);
    pc(&mut n, 2, |s, c| {
        s.udp_bind(addr).unwrap();
        let bytes = sund_packet::udp::UdpDatagram::new(7777, 9000, vec![7; 24]).encode();
        let mut part = |id, off: usize, len: usize| {
            let mut p = Ipv4Packet::new(A, B, Ipv4Protocol::Udp, bytes[off..off + len].to_vec());
            p.identification = id;
            p.fragment_offset = (off / 8) as u16;
            p.more_fragments = off + len < 32;
            p.dont_fragment = false;
            s.receive_ipv4(c, 0, p);
        };
        part(1, 16, 16);
        part(1, 16, 16);
        part(1, 0, 16);
        part(2, 0, 16);
        part(2, 8, 24);
        part(3, 0, 16);
        assert_eq!(s.udp_recv_from(addr).unwrap().payload, vec![7; 24]);
        assert!(s.udp_recv_from(addr).is_none());
    });
    run(&mut n, 31000);
    assert!(
        n.log()
            .entries()
            .any(|e| e.text.contains("reassembly timeout"))
    );
}
