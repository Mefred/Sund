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

use sund_devices::tcp::{State, Stream};
fn pair(n: &mut Network) -> (Stream, Stream) {
    let server = Addr::new(B, 80);
    pc(n, 2, |s, _| s.tcp_listen(server, 8).unwrap());
    let a = pc(n, 1, |s, c| s.tcp_connect(c, 0, server).unwrap());
    run(n, 50);
    let b = pc(n, 2, |s, _| s.tcp_accept(server).unwrap());
    assert_eq!(a.peer, b.local);
    assert_eq!(a.local, b.peer);
    (a, b)
}
#[test]
fn tcp_window_half_close_and_time_wait() {
    let mut n = lab();
    let (a, b) = pair(&mut n);
    let bytes = (0..200000).map(|x| x as u8).collect::<Vec<_>>();
    pc(&mut n, 1, |s, c| {
        assert_eq!(s.tcp_write(c, a, &bytes).unwrap(), bytes.len())
    });
    run(&mut n, 200);
    let state = pc(&mut n, 1, |s, _| s.tcp_status(a).unwrap());
    assert!(state.sack_permitted);
    assert_eq!(state.peer_window_scale, Some(2));
    assert_eq!(state.peer_window, 0);
    assert!(state.congestion_window > 2920);
    let mut received = Vec::new();
    for _ in 0..20 {
        received.extend(pc(&mut n, 2, |s, c| s.tcp_read(c, b, 12000).unwrap()));
        run(&mut n, 100);
    }
    assert_eq!(received, bytes);
    pc(&mut n, 1, |s, c| s.tcp_shutdown(c, a).unwrap());
    run(&mut n, 100);
    pc(&mut n, 2, |s, c| {
        assert_eq!(s.tcp_status(b).unwrap().state, State::CloseWait);
        s.tcp_write(c, b, b"done").unwrap();
        s.tcp_shutdown(c, b).unwrap();
    });
    run(&mut n, 100);
    pc(&mut n, 1, |s, c| {
        assert_eq!(s.tcp_status(a).unwrap().state, State::TimeWait);
        assert_eq!(s.tcp_read(c, a, 100).unwrap(), b"done");
    });
    run(&mut n, 121000);
    assert!(pc(&mut n, 1, |s, _| s.tcp_status(a)).is_none());
}
#[test]
fn tcp_reset_and_loss_replay() {
    let mut n = lab();
    let bad = pc(&mut n, 1, |s, c| {
        s.tcp_connect(c, 0, Addr::new(B, 89)).unwrap()
    });
    run(&mut n, 100);
    assert!(pc(&mut n, 1, |s, _| s.tcp_status(bad)).is_none());
    assert!(n.log().entries().any(|e| e.text.contains("RST")));
    let (a, b) = pair(&mut n);
    let initial = pc(&mut n, 1, |s, _| s.tcp_status(a).unwrap());
    assert!(initial.smoothed_rtt.is_some());
    n.disconnect(NodeId(0), 1).unwrap();
    pc(&mut n, 1, |s, c| s.tcp_write(c, a, b"recovered").unwrap());
    run(&mut n, 1200);
    assert_eq!(
        pc(&mut n, 1, |s, _| s.tcp_status(a).unwrap().retransmissions),
        1
    );
    let retry = pc(&mut n, 1, |s, _| s.tcp_status(a).unwrap());
    assert_eq!(retry.retransmission_timeout, Duration::from_secs(2));
    assert_eq!(retry.smoothed_rtt, initial.smoothed_rtt);
    let baseline = n.fork();
    for _ in 0..2 {
        n = baseline.fork();
        n.connect(
            (NodeId(0), 1),
            (NodeId(2), 0),
            LinkConfig::ethernet(100000000),
        )
        .unwrap();
        run(&mut n, 3000);
        assert_eq!(
            pc(&mut n, 2, |s, c| s.tcp_read(c, b, 100).unwrap()),
            b"recovered"
        );
        assert_eq!(pc(&mut n, 1, |s, _| s.tcp_status(a).unwrap().queued), 0);
    }
}

#[test]
fn tcp_resegments_after_path_mtu_feedback() {
    let mut n = lab();
    let (a, b) = pair(&mut n);
    n.device_as_mut::<Router>(NodeId(0))
        .unwrap()
        .stack
        .set_mtu(1, 576)
        .unwrap();
    let data = vec![3; 4096];
    pc(&mut n, 1, |s, c| s.tcp_write(c, a, &data).unwrap());
    run(&mut n, 500);
    assert_eq!(
        pc(&mut n, 2, |s, c| s.tcp_read(c, b, 9999).unwrap()).len(),
        data.len()
    );
}
#[test]
fn simultaneous_open_and_close() {
    let mut n = lab();
    let a = pc(&mut n, 1, |s, c| {
        s.tcp_connect(c, 1200, Addr::new(B, 1300)).unwrap()
    });
    let b = pc(&mut n, 2, |s, c| {
        s.tcp_connect(c, 1300, Addr::new(A, 1200)).unwrap()
    });
    run(&mut n, 100);
    for (id, key) in [(1, a), (2, b)] {
        pc(&mut n, id, |s, c| {
            assert_eq!(s.tcp_status(key).unwrap().state, State::Established);
            s.tcp_shutdown(c, key).unwrap();
        });
    }
    run(&mut n, 100);
    for (id, key) in [(1, a), (2, b)] {
        assert_eq!(
            pc(&mut n, id, |s, _| s.tcp_status(key).unwrap().state),
            State::TimeWait
        );
    }
}

#[test]
fn udp_peer_filter_and_unconnected_delivery_preserve_boundaries() {
    let mut n = lab();
    let service = Addr::new(B, 5000);
    let (a, b) = pc(&mut n, 1, |s, _| {
        let a = s.udp_bind(Addr::new(A, 0)).unwrap();
        let b = s.udp_bind(Addr::new(A, 0)).unwrap();
        assert_ne!(a, b);
        (a, b)
    });
    let wildcard = pc(&mut n, 2, |s, _| {
        let addr = s.udp_bind(Addr::new(Ip::UNSPECIFIED, 5000)).unwrap();
        assert!(s.udp_bind(service).is_err());
        s.udp_connect(addr, Some(a)).unwrap();
        addr
    });
    pc(&mut n, 1, |s, c| {
        for (from, data) in [
            (b, b"filtered".to_vec()),
            (a, vec![]),
            (a, b"payload".to_vec()),
        ] {
            s.udp_send_to(c, from, Some(service), data).unwrap();
        }
    });
    run(&mut n, 100);
    pc(&mut n, 2, |s, _| {
        let first = s.udp_recv_from(wildcard).unwrap();
        assert_eq!((first.source, first.destination), (a, service));
        assert!(first.payload.is_empty());
        assert_eq!(s.udp_recv_from(wildcard).unwrap().payload, b"payload");
        assert!(s.udp_recv_from(wildcard).is_none());
        s.udp_connect(wildcard, None).unwrap();
    });
    pc(&mut n, 1, |s, c| {
        s.udp_send_to(c, b, Some(service), vec![7]).unwrap()
    });
    run(&mut n, 100);
    pc(&mut n, 2, |s, _| {
        assert_eq!(s.udp_recv_from(wildcard).unwrap().source, b);
        assert!(s.udp_close(wildcard));
        assert_eq!(s.udp_bind(service), Ok(service));
    });
}

#[test]
fn ipv6_rejects_bad_udp_checksums_and_suppresses_recursive_errors() {
    use sund_devices::ipv6::Prefix;
    use sund_packet::{EtherType, Frame, ipv6::Packet, udp::UdpDatagram};
    let mut n = lab();
    let src = "2001:db8::1".parse().unwrap();
    let dst = "2001:db8::2".parse().unwrap();
    let router = &mut n.device_as_mut::<Router>(NodeId(0)).unwrap().stack;
    router.with_v6(|v, _| {
        v.set(0, Some(Prefix(src, 64)));
        v.routing = true;
    });
    let router_mac = router.interface(0).unwrap().mac;
    let host_mac = pc(&mut n, 1, |s, _| {
        s.with_v6(|v, _| v.set(0, Some(Prefix(dst, 64))));
        s.interface(0).unwrap().mac
    });
    let send = |n: &mut Network, p: Packet| {
        n.transmit_as(
            NodeId(0),
            0,
            Frame::new(host_mac, router_mac, EtherType::Ipv6, p.encode().unwrap()),
        );
        run(n, 100);
    };
    let errors = |n: &Network, pattern: &str| {
        n.log()
            .entries()
            .filter(|e| e.text.contains(pattern))
            .count()
    };
    let mut packet = Packet {
        src,
        dst,
        hops: 64,
        class_flow: 0,
        next: 17,
        data: UdpDatagram::new(1000, 2000, vec![9]).encode(),
    };
    send(&mut n, packet.clone());
    assert_eq!(errors(&n, "invalid IPv6 UDP checksum"), 1);
    assert_eq!(errors(&n, "ICMPv6 destination unreachable"), 0);
    packet.next = 250;
    send(&mut n, packet);
    assert!(errors(&n, "ICMPv6 parameter problem") > 0);
    // An incoming error with an expired hop limit must never elicit another error.
    let remote = "2001:db8:1::4".parse().unwrap();
    let error = Packet::icmp(dst, remote, 1, 1, &[0; 4]);
    n.transmit_as(
        NodeId(1),
        0,
        Frame::new(
            router_mac,
            host_mac,
            EtherType::Ipv6,
            error.encode().unwrap(),
        ),
    );
    run(&mut n, 100);
    assert_eq!(errors(&n, "ICMPv6 time exceeded"), 0);
}

#[test]
fn ipv6_reassembly_out_of_order_atomic_overlap_and_timeout() {
    use sund_devices::ipv6::Prefix;
    use sund_packet::{EtherType, Frame, ipv6::Packet, udp::UdpDatagram};
    let mut n = lab();
    let src = "2001:db8::1".parse().unwrap();
    let dst = "2001:db8::2".parse().unwrap();
    let router = &mut n.device_as_mut::<Router>(NodeId(0)).unwrap().stack;
    router.with_v6(|v, _| v.set(0, Some(Prefix(src, 64))));
    let mac = router.interface(0).unwrap().mac;
    let (host_mac, socket) = pc(&mut n, 1, |s, _| {
        s.with_v6(|v, _| v.set(0, Some(Prefix(dst, 64))));
        (
            s.interface(0).unwrap().mac,
            s.udp6_bind("[::]:9999".parse().unwrap()).unwrap(),
        )
    });
    let wire = UdpDatagram::new(8888, 9999, vec![17; 40])
        .with_checksum(src.into(), dst.into())
        .encode();
    let inject = |n: &mut Network, id: u32, start: usize, end: usize, more: bool| {
        let mut data = vec![17, 0];
        data.extend(((start as u16) | u16::from(more)).to_be_bytes());
        data.extend(id.to_be_bytes());
        data.extend(&wire[start..end]);
        let p = Packet {
            src,
            dst,
            next: 44,
            class_flow: 0,
            hops: 64,
            data,
        };
        n.handle_frame_at(
            NodeId(1),
            0,
            Frame::new(host_mac, mac, EtherType::Ipv6, p.encode().unwrap()),
        );
    };
    let recv = |n: &mut Network| pc(n, 1, |s, _| s.udp6_recv_from(socket).map(|d| d.payload));
    // Hop-by-Hop options precede the Fragment header on every fragment.
    // Destination Options and UDP start inside the reassembled portion.
    let mut payload = vec![17, 0, 1, 4, 0, 0, 0, 0];
    payload.extend(&wire);
    for (offset, end, more) in [(32usize, 56, false), (0, 32, true)] {
        let mut data = vec![44, 0, 1, 4, 0, 0, 0, 0, 60, 0];
        data.extend(((offset as u16) | u16::from(more)).to_be_bytes());
        data.extend(85u32.to_be_bytes());
        data.extend(&payload[offset..end]);
        let p = Packet {
            src,
            dst,
            next: 0,
            class_flow: 0,
            hops: 64,
            data,
        };
        n.handle_frame_at(
            NodeId(1),
            0,
            Frame::new(host_mac, mac, EtherType::Ipv6, p.encode().unwrap()),
        );
    }
    assert_eq!(recv(&mut n), Some(vec![17; 40]));
    inject(&mut n, 7, 24, 48, false);
    inject(&mut n, 7, 0, 48, false);
    assert_eq!(recv(&mut n), Some(vec![17; 40]));
    inject(&mut n, 7, 0, 24, true);
    assert_eq!(recv(&mut n), Some(vec![17; 40]));
    inject(&mut n, 8, 0, 24, true);
    inject(&mut n, 8, 16, 48, false);
    assert!(recv(&mut n).is_none());
    inject(&mut n, 9, 0, 24, true);
    run(&mut n, 61000);
    inject(&mut n, 9, 24, 48, false);
    assert!(recv(&mut n).is_none());
    assert!(
        n.log()
            .entries()
            .any(|e| e.text.contains("IPv6 reassembly timeout"))
    );
    assert!(
        n.log()
            .entries()
            .any(|e| e.text.contains("ICMPv6 time exceeded"))
    );
}

#[test]
fn ipv6_redirect_requires_current_first_hop_and_recent_quotation() {
    use sund_devices::ipv6::{Prefix, link_local};
    use sund_packet::{EtherType, Frame, ipv6::Packet, udp::UdpDatagram};
    let mut n = lab();
    let src = "2001:db8::2".parse().unwrap();
    let dst: std::net::Ipv6Addr = "2001:db8:1::9".parse().unwrap();
    let better = "fe80::20".parse::<std::net::Ipv6Addr>().unwrap();
    let router = &mut n.device_as_mut::<Router>(NodeId(0)).unwrap().stack;
    router.with_v6(|v, _| v.set(0, Some(Prefix("2001:db8::1".parse().unwrap(), 64))));
    let mac = router.interface(0).unwrap().mac;
    let gw = link_local(mac);
    let host_mac = pc(&mut n, 1, |s, c| {
        s.with_v6(|v, _| {
            v.set(0, Some(Prefix(src, 64)));
            v.routes.insert(Prefix("::".parse().unwrap(), 0), gw);
        });
        let a = s.udp6_bind("[::]:9999".parse().unwrap()).unwrap();
        s.udp6_send_to(c, a, Some("[2001:db8:1::9]:8080".parse().unwrap()), vec![])
            .unwrap();
        s.interface(0).unwrap().mac
    });
    run(&mut n, 200);
    let redirect = |n: &mut Network, from, hops, port| {
        let data = UdpDatagram::new(port, 8080, vec![])
            .with_checksum(src.into(), dst.into())
            .encode();
        let p = Packet {
            src,
            dst,
            hops: 64,
            next: 17,
            class_flow: 0,
            data,
        };
        let mut body = vec![0; 4];
        body.extend(better.octets());
        body.extend(dst.octets());
        body.extend([4, 7, 0, 0, 0, 0, 0, 0]);
        body.extend(p.encode().unwrap());
        let redirect = Packet::icmp(from, src, hops, 137, &body);
        n.handle_frame_at(
            NodeId(1),
            0,
            Frame::new(host_mac, mac, EtherType::Ipv6, redirect.encode().unwrap()),
        );
        pc(n, 1, |s, _| {
            s.v6.as_ref().unwrap().lookup(s, dst).unwrap().1
        })
    };
    assert_eq!(redirect(&mut n, better, 255, 9999), gw);
    assert_eq!(redirect(&mut n, gw, 254, 9999), gw);
    assert_eq!(redirect(&mut n, gw, 255, 9998), gw);
    assert_eq!(redirect(&mut n, gw, 255, 9999), better);
}

#[test]
fn urgent_stream_boundaries_survive_loss_and_partial_reads() {
    let mut n = lab();
    let (a, b) = pair(&mut n);
    n.disconnect(NodeId(0), 1).unwrap();
    pc(&mut n, 1, |s, c| {
        assert_eq!(s.tcp_write_urgent(c, a, b"urgent").unwrap(), 6);
    });
    run(&mut n, 100);
    n.connect(
        (NodeId(2), 0),
        (NodeId(0), 1),
        LinkConfig::ethernet(100000000),
    )
    .unwrap();
    run(&mut n, 1300);
    pc(&mut n, 1, |s, c| {
        assert!(s.tcp_status(a).unwrap().retransmissions > 0);
        s.tcp_write_urgent(c, a, b"!").unwrap();
        s.tcp_write(c, a, b"ordinary").unwrap();
    });
    run(&mut n, 100);
    pc(&mut n, 2, |s, c| {
        let status = s.tcp_status(b).unwrap();
        assert_eq!((status.urgent_remaining, status.urgent_events), (7, 2));
        assert_eq!(s.tcp_read(c, b, 2).unwrap(), b"ur");
        assert_eq!(s.tcp_status(b).unwrap().urgent_remaining, 5);
        assert_eq!(s.tcp_read(c, b, 100).unwrap(), b"gent!");
        assert_eq!(s.tcp_status(b).unwrap().urgent_remaining, 0);
        assert_eq!(s.tcp_read(c, b, 100).unwrap(), b"ordinary");
    });
    assert_eq!(
        n.log()
            .entries()
            .filter(|e| e.text.contains("urgent pointer advanced"))
            .count(),
        2
    );
}
