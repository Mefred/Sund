use sund_app::Studio;
use sund_core::NodeId;
use sund_devices::{Switch, SwitchKernel};
use sund_packet::{EtherType, Frame, MacAddr};
fn command(s: &mut Studio, line: &str) -> String {
    let rows = s.terminal("SW0", line, false).unwrap().output;
    assert!(!rows.last().unwrap().starts_with('%'), "{line}: {rows:?}");
    rows.join("\n")
}
fn config(s: &mut Studio, lines: &[&str]) {
    command(s, "conf t");
    for l in lines {
        command(s, l);
    }
    command(s, "end");
}
fn lab() -> Studio {
    let mut d = Studio::triangle().unwrap().doc;
    let mut uplink = d.links[0].clone();
    uplink.a.port = "Fa0/4".into();
    d.links.retain(|l| l.a.node.starts_with("PC"));
    for (i, l) in d.links.iter_mut().enumerate() {
        l.b.node = "SW0".into();
        l.b.port = format!("Fa0/{}", i + 1);
    }
    d.links.push(uplink);
    let mut s = Studio::new(d).unwrap();
    command(&mut s, "enable");
    s
}
fn sw(s: &Studio) -> &SwitchKernel {
    &s.net.device_as::<Switch>(NodeId(0)).unwrap().kernel
}
fn run(s: &mut Studio, t: u64) {
    assert!(s.net.run_bounded(std::time::Duration::from_secs(t), 10000))
}
fn mac(n: u8) -> MacAddr {
    MacAddr([2, 0, 0, 0, 0, n])
}
fn send(s: &mut Studio, pc: u32, n: u8, dst: MacAddr) {
    s.net.transmit_as(
        NodeId(pc + 3),
        0,
        Frame::new(dst, mac(n), EtherType::Other(0x9000), vec![0; 64]),
    );
    run(s, 1);
}
const ALL: MacAddr = MacAddr([255; 6]);
#[test]
fn sticky_static_protect_and_replay() {
    let mut s = lab();
    config(
        &mut s,
        &[
            "int fa0/1",
            "switchport port-security",
            "switchport port-security maximum 2",
            "switchport port-security violation protect",
            "switchport port-security mac-address 0200.0000.0001",
            "switchport port-security mac-address sticky",
        ],
    );
    send(&mut s, 0, 2, ALL);
    send(&mut s, 0, 3, ALL);
    let show = command(&mut s, "show port-security address");
    assert!(show.contains("Sticky") && show.contains("Static"), "{show}");
    let snapshot = s.snapshot();
    for bytes in [snapshot.to_sbf().unwrap(), snapshot.to_json().into_bytes()] {
        let mut r = Studio::open("secure.sund", &bytes).unwrap().0;
        for c in ["enable", "copy run start", "reload", "enable"] {
            command(&mut r, c);
        }
        send(&mut r, 0, 3, ALL);
        send(&mut r, 1, 2, ALL);
        let k = sw(&r);
        let sec = k.ports[0].security.as_ref().unwrap();
        assert_eq!(sec.violations, 0);
        assert!(k.ports[0].is_forwarding());
        assert_eq!(k.mac_table[&(1, mac(2))].port, 0);
        assert_eq!(k.mac_table[&(1, mac(1))].entry_type, "SECURE");
        assert!(!k.mac_table.contains_key(&(1, mac(3))));
    }
}
#[test]
fn secure_absolute_and_inactivity_timers() {
    for kind in ["absolute", "inactivity"] {
        let mut s = lab();
        config(
            &mut s,
            &[
                "int fa0/1",
                "switchport port-security",
                "switchport port-security aging time 1",
                &format!("switchport port-security aging type {kind}"),
            ],
        );
        send(&mut s, 0, 1, ALL);
        run(&mut s, 39);
        send(&mut s, 0, 1, ALL);
        run(&mut s, 21);
        assert_eq!(
            sw(&s).mac_table.contains_key(&(1, mac(1))),
            kind == "inactivity"
        );
        run(&mut s, 40);
        assert!(!sw(&s).mac_table.contains_key(&(1, mac(1))));
        send(&mut s, 0, 2, ALL);
        assert!(sw(&s).mac_table.contains_key(&(1, mac(2))));
    }
}
#[test]
fn static_entry_blocks_moves_and_does_not_flood_when_down() {
    let mut s = lab();
    let add = "mac address-table static 0200.0000.0001 vlan 1 interface Fa0/1";
    config(&mut s, &[add]);
    send(&mut s, 1, 1, ALL);
    assert_eq!(sw(&s).mac_table[&(1, mac(1))].port, 0);
    config(&mut s, &["int fa0/1", "shutdown"]);
    send(&mut s, 1, 2, mac(1));
    run(&mut s, 320);
    assert_eq!(sw(&s).mac_table[&(1, mac(1))].entry_type, "STATIC");
    config(&mut s, &[&format!("no {add}")]);
    send(&mut s, 1, 1, ALL);
    assert_eq!(sw(&s).mac_table[&(1, mac(1))].port, 1);
    config(&mut s, &["int fa0/1", "no shutdown"]);
    send(&mut s, 0, 1, ALL);
    assert_eq!(sw(&s).mac_table[&(1, mac(1))].port, 0);
}

#[test]
fn storm_windows_are_per_class_and_shutdown_is_recoverable() {
    let mut s = lab();
    config(
        &mut s,
        &[
            "int fa0/1",
            "storm-control broadcast level pps 1",
            "storm-control multicast level pps 1",
            "storm-control unicast level pps 1",
        ],
    );
    let mut s = Studio::open("storm.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    command(&mut s, "enable");
    let burst = |s: &mut Studio, dst| {
        for n in 1..=3 {
            s.net.transmit_as(
                NodeId(3),
                0,
                Frame::new(dst, mac(n), EtherType::Other(0x9000), vec![0; 64]),
            );
        }
    };
    for dst in [ALL, MacAddr([1, 0, 94, 1, 2, 3]), mac(90)] {
        burst(&mut s, dst);
    }
    run(&mut s, 2);
    let storm = sw(&s).ports[0].storm.as_ref().unwrap();
    assert_eq!(storm.dropped, [2, 2, 2]);
    assert!(!storm.disabled);
    assert!(!sw(&s).mac_table.contains_key(&(1, mac(3))));
    send(&mut s, 0, 3, ALL);
    assert!(sw(&s).mac_table.contains_key(&(1, mac(3))));
    config(&mut s, &["int fa0/1", "storm-control action shutdown"]);
    burst(&mut s, ALL);
    run(&mut s, 2);
    assert!(!sw(&s).ports[0].is_forwarding());
    assert!(
        command(&mut s, "show interfaces status err-disabled")
            .contains("err-disabled storm-control")
    );
    config(
        &mut s,
        &[
            "int fa0/1",
            "shutdown",
            "no storm-control action shutdown",
            "no shutdown",
        ],
    );
    assert!(sw(&s).ports[0].is_forwarding());
}
#[test]
fn dhcp_rate_and_untrusted_option_are_checked_before_learning() {
    use sund_packet::{
        dhcp::{DhcpMessage, DhcpOption},
        ipv4::{Ipv4Packet, Ipv4Protocol},
        udp::UdpDatagram,
    };
    let mut s = lab();
    config(
        &mut s,
        &[
            "ip dhcp snooping",
            "ip dhcp snooping vlan 1",
            "ip dhcp snooping information option",
            "int fa0/1",
            "ip dhcp snooping limit rate 2",
        ],
    );
    let offer = |s: &mut Studio, n, spoof| {
        let mut msg = DhcpMessage::discover(1, mac(n).0, None);
        if spoof {
            msg.options.push(DhcpOption::Unknown {
                code: 82,
                data: vec![1, 1, 7],
            });
        }
        let udp = UdpDatagram::new(68, 67, msg.encode());
        let pkt = Ipv4Packet::new(
            std::net::Ipv4Addr::UNSPECIFIED,
            std::net::Ipv4Addr::BROADCAST,
            Ipv4Protocol::Udp,
            udp.encode(),
        );
        s.net.transmit_as(
            NodeId(3),
            0,
            Frame::new(ALL, mac(n), EtherType::Ipv4, pkt.encode()),
        );
    };
    offer(&mut s, 1, true);
    offer(&mut s, 2, false);
    offer(&mut s, 3, false);
    run(&mut s, 3);
    let k = sw(&s);
    assert_eq!(k.snooping.guard.counters["DHCP rate limit"], 1);
    assert_eq!(k.snooping.guard.counters["untrusted Option 82"], 1);
    assert!(!k.mac_table.contains_key(&(1, mac(1))));
    assert!(!k.mac_table.contains_key(&(1, mac(3))));
    offer(&mut s, 3, false);
    run(&mut s, 1);
    assert!(sw(&s).mac_table.contains_key(&(1, mac(3))));
}

fn capture_lab() -> Studio {
    let mut d = lab().doc;
    let mut n = d.nodes[4].clone();
    n.name = "Analyzer".into();
    n.config.clear();
    d.nodes.push(n);
    let mut l = d.links[0].clone();
    l.a.node = "Analyzer".into();
    l.b.port = "Fa0/3".into();
    d.links.push(l);
    let mut s = Studio::new(d).unwrap();
    command(&mut s, "enable");
    s
}
fn observed(s: &Studio) -> usize {
    s.net
        .log()
        .entries()
        .filter(|e| e.node == Some(NodeId(5)) && matches!(e.kind, sund_sim::LogKind::FrameRx))
        .count()
}
#[test]
fn mirror_directions_and_destination_isolation() {
    for (direction, rx, tx) in [("both", 1, 1), ("rx", 1, 0), ("tx", 0, 1)] {
        let mut s = capture_lab();
        config(
            &mut s,
            &[
                &format!("monitor session 1 source interface Fa0/1 {direction}"),
                "monitor session 1 destination interface Fa0/3",
            ],
        );
        let mut s = Studio::open("span.sbf", &s.doc.to_sbf().unwrap())
            .unwrap()
            .0;
        command(&mut s, "enable");
        assert!(command(&mut s, "show monitor session 1").contains("active"));
        send(&mut s, 0, 1, ALL);
        assert_eq!(observed(&s), rx);
        send(&mut s, 1, 2, mac(1));
        assert_eq!(observed(&s), rx + tx);
        send(&mut s, 2, 3, ALL);
        assert!(!sw(&s).mac_table.contains_key(&(1, mac(3))));
        config(&mut s, &["no monitor session 1"]);
        send(&mut s, 2, 3, ALL);
        assert!(sw(&s).mac_table.contains_key(&(1, mac(3))));
    }
}

#[test]
fn multicast_listener_reports_prune_and_expire_per_family() {
    use sund_packet::{
        checksum::internet_checksum,
        ipv4::{Ipv4Packet, Ipv4Protocol},
        ipv6::Packet,
    };
    let mut s = capture_lab();
    config(&mut s, &["ip igmp snooping", "ipv6 mld snooping"]);
    let mut s = Studio::open("groups.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    command(&mut s, "enable");
    for v6 in [false, true] {
        let report = |leave: bool| {
            if v6 {
                let group = "ff3e::7".parse::<std::net::Ipv6Addr>().unwrap();
                let mut body = vec![0; 4];
                body.extend(group.octets());
                let ip = Packet::icmp(
                    "fe80::1".parse().unwrap(),
                    if leave {
                        "ff02::2".parse().unwrap()
                    } else {
                        group
                    },
                    1,
                    if leave { 132 } else { 131 },
                    &body,
                );
                Frame::new(
                    MacAddr([51, 51, 0, 0, 0, if leave { 2 } else { 7 }]),
                    mac(1),
                    EtherType::Ipv6,
                    ip.encode().unwrap(),
                )
            } else {
                let mut b = vec![if leave { 0x17 } else { 0x16 }, 0, 0, 0, 239, 1, 2, 3];
                let sum = internet_checksum(&b);
                b[2..4].copy_from_slice(&sum.to_be_bytes());
                let mut ip = Ipv4Packet::new(
                    "10.0.0.1".parse().unwrap(),
                    if leave { "224.0.0.2" } else { "239.1.2.3" }
                        .parse()
                        .unwrap(),
                    Ipv4Protocol::Other(2),
                    b,
                );
                ip.ttl = 1;
                Frame::new(
                    MacAddr([1, 0, 94, 1, 2, 3]),
                    mac(1),
                    EtherType::Ipv4,
                    ip.encode(),
                )
            }
        };
        let data = if v6 {
            let ip = Packet::icmp(
                "2001:db8::1".parse().unwrap(),
                "ff3e::7".parse().unwrap(),
                20,
                128,
                &[0; 12],
            );
            Frame::new(
                MacAddr([51, 51, 0, 0, 0, 7]),
                mac(2),
                EtherType::Ipv6,
                ip.encode().unwrap(),
            )
        } else {
            let ip = Ipv4Packet::new(
                "10.0.0.2".parse().unwrap(),
                "239.1.2.3".parse().unwrap(),
                Ipv4Protocol::Udp,
                vec![0; 20],
            );
            Frame::new(
                MacAddr([1, 0, 94, 1, 2, 3]),
                mac(2),
                EtherType::Ipv4,
                ip.encode(),
            )
        };
        let expect = |s: &mut Studio, n| {
            let before = observed(s);
            let receiver = |s: &Studio| {
                s.net
                    .log()
                    .entries()
                    .filter(|e| {
                        e.node == Some(NodeId(3)) && matches!(e.kind, sund_sim::LogKind::FrameRx)
                    })
                    .count()
            };
            let p = receiver(s);
            s.net.transmit_as(NodeId(4), 0, data.clone());
            run(s, 1);
            assert_eq!(receiver(s), p + 1);
            assert_eq!(observed(s), before + n);
        };
        expect(&mut s, 1);
        s.net.transmit_as(NodeId(3), 0, report(false));
        run(&mut s, 1);
        let table = command(
            &mut s,
            if v6 {
                "show ipv6 mld snooping groups"
            } else {
                "show ip igmp snooping groups"
            },
        );
        assert!(
            table.contains(if v6 { "ff3e::7" } else { "239.1.2.3" }),
            "{table}"
        );
        expect(&mut s, 0);
        s.net.transmit_as(NodeId(3), 0, report(true));
        run(&mut s, 4);
        expect(&mut s, 1);
        s.net.transmit_as(NodeId(3), 0, report(false));
        run(&mut s, 265);
        expect(&mut s, 1);
        let filtered = |kind: u8, broken: bool| {
            let mut body = vec![0, 0, 0, if broken { 2 } else { 1 }, kind, 0, 0, 1];
            if v6 {
                body.extend("ff3e::7".parse::<std::net::Ipv6Addr>().unwrap().octets());
                body.extend(
                    "2001:db8::1"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets(),
                );
                let ip = Packet::icmp(
                    "fe80::1".parse().unwrap(),
                    "ff02::16".parse().unwrap(),
                    1,
                    143,
                    &body,
                );
                Frame::new(
                    MacAddr([51, 51, 0, 0, 0, 22]),
                    mac(1),
                    EtherType::Ipv6,
                    ip.encode().unwrap(),
                )
            } else {
                body.extend([239, 1, 2, 3, 10, 0, 0, 2]);
                let mut b = vec![0x22, 0, 0, 0];
                b.extend(body);
                let sum = internet_checksum(&b);
                b[2..4].copy_from_slice(&sum.to_be_bytes());
                let mut ip = Ipv4Packet::new(
                    "10.0.0.1".parse().unwrap(),
                    "224.0.0.22".parse().unwrap(),
                    Ipv4Protocol::Other(2),
                    b,
                );
                ip.ttl = 1;
                Frame::new(
                    MacAddr([1, 0, 94, 0, 0, 22]),
                    mac(1),
                    EtherType::Ipv4,
                    ip.encode(),
                )
            }
        };
        for (kind, broken, allowed) in [
            (1, false, true),
            (2, true, true),
            (2, false, false),
            (5, false, true),
            (6, false, false),
            (3, false, true),
            (4, false, false),
        ] {
            s.net.transmit_as(NodeId(3), 0, filtered(kind, broken));
            run(&mut s, 1);
            let received = |s: &Studio| {
                s.net
                    .log()
                    .entries()
                    .filter(|e| {
                        e.node == Some(NodeId(3)) && matches!(e.kind, sund_sim::LogKind::FrameRx)
                    })
                    .count()
            };
            let n = received(&s);
            s.net.transmit_as(NodeId(4), 0, data.clone());
            run(&mut s, 1);
            assert_eq!(
                received(&s),
                n + usize::from(allowed),
                "v6={v6} kind={kind}"
            );
        }
        let show = if v6 {
            "show ipv6 mld snooping groups"
        } else {
            "show ip igmp snooping groups"
        };
        // Refresh only B. A must age out while B remains a live subscription.
        s.net.transmit_as(NodeId(3), 0, filtered(1, false));
        run(&mut s, 120);
        let mut second = filtered(5, false);
        if v6 {
            let ip = Packet::decode(&second.payload).unwrap();
            let mut body = ip.data[4..].to_vec();
            *body.last_mut().unwrap() = 9;
            second.payload = Packet::icmp(ip.src, ip.dst, 1, 143, &body)
                .encode()
                .unwrap();
        } else {
            let mut ip = Ipv4Packet::decode(&second.payload).unwrap();
            *ip.payload.last_mut().unwrap() = 9;
            ip.payload[2..4].fill(0);
            let sum = internet_checksum(&ip.payload);
            ip.payload[2..4].copy_from_slice(&sum.to_be_bytes());
            second.payload = ip.encode();
        }
        s.net.transmit_as(NodeId(3), 0, second);
        run(&mut s, 150);
        let table = command(&mut s, show);
        assert!(
            table.contains(if v6 { "2001:db8::9" } else { "10.0.0.9" }),
            "{table}"
        );
        assert!(
            !table.contains(if v6 { "2001:db8::1" } else { "10.0.0.2" }),
            "{table}"
        );
        let before = s
            .net
            .log()
            .entries()
            .filter(|e| e.node == Some(NodeId(3)) && matches!(e.kind, sund_sim::LogKind::FrameRx))
            .count();
        s.net.transmit_as(NodeId(4), 0, data.clone());
        run(&mut s, 1);
        assert_eq!(
            s.net
                .log()
                .entries()
                .filter(
                    |e| e.node == Some(NodeId(3)) && matches!(e.kind, sund_sim::LogKind::FrameRx)
                )
                .count(),
            before
        );
        config(
            &mut s,
            &[if v6 {
                "ipv6 mld snooping querier address fe80::5"
            } else {
                "ip igmp snooping querier address 10.0.0.5"
            }],
        );
        run(&mut s, 1);
        let group = if v6 { "ff3e::7" } else { "239.1.2.3" };
        let queries = |s: &Studio| {
            s.net
                .log()
                .entries()
                .filter(|e| {
                    e.node == Some(NodeId(3))
                        && matches!(e.kind, sund_sim::LogKind::FrameRx)
                        && e.text.contains("Query group")
                        && e.text.contains(group)
                })
                .map(|e| e.time)
                .collect::<Vec<_>>()
        };
        s.net.transmit_as(NodeId(3), 0, report(true));
        run(&mut s, 3);
        let q = queries(&s);
        assert_eq!(q.len(), 2, "{q:?}");
        assert_eq!(q[1].duration_since(q[0]), std::time::Duration::from_secs(1));
        let out = command(&mut s, show);
        assert!(!out.rsplit(show).next().unwrap().contains(group), "{out}");
        s.net.transmit_as(NodeId(3), 0, report(false));
        s.net.transmit_as(NodeId(3), 0, report(true));
        assert!(s.net.run_bounded(std::time::Duration::from_millis(50), 500));
        s.net.transmit_as(NodeId(3), 0, report(false));
        run(&mut s, 3);
        assert_eq!(queries(&s).len(), 3);
        assert!(
            command(&mut s, show)
                .rsplit(show)
                .next()
                .unwrap()
                .contains(group)
        );
    }
}

#[test]
fn snooping_renewal_release_and_admin_reset() {
    use sund_packet::{
        dhcp::{DhcpMessage, DhcpOption, MessageType, Op},
        ipv4::{Ipv4Packet, Ipv4Protocol},
        udp::UdpDatagram,
    };
    let mut s = lab();
    config(
        &mut s,
        &[
            "ip dhcp snooping",
            "ip dhcp snooping vlan 1",
            "int fa0/2",
            "ip dhcp snooping trust",
        ],
    );
    let addr = "192.0.2.11".parse().unwrap();
    let server = "192.0.2.1".parse().unwrap();
    let client = mac(1).0;
    let transmit = |s: &mut Studio, msg: DhcpMessage, from_server: bool| {
        let (id, src, port) = if from_server {
            (4, server, 67)
        } else {
            (3, msg.ciaddr, 68)
        };
        let udp = UdpDatagram::new(port, 135 - port, msg.encode());
        let ip = Ipv4Packet::new(
            src,
            std::net::Ipv4Addr::BROADCAST,
            Ipv4Protocol::Udp,
            udp.encode(),
        );
        s.net.transmit_as(
            NodeId(id),
            0,
            Frame::new(
                ALL,
                if from_server { mac(2) } else { mac(1) },
                EtherType::Ipv4,
                ip.encode(),
            ),
        );
        run(s, 1);
    };
    let lease = |s: &mut Studio, xid, renew| {
        let mut request = DhcpMessage::request(xid, client, addr, server);
        if renew {
            request.ciaddr = addr;
        }
        transmit(s, request, false);
        let ack = DhcpMessage::reply(Op::BootReply, MessageType::Ack, xid, client, addr, server)
            .with_option(DhcpOption::LeaseTime(30));
        transmit(s, ack, true);
    };
    lease(&mut s, 11, false);
    let expiry = sw(&s).snooping.bindings[&(1, client)].2;
    run(&mut s, 15);
    lease(&mut s, 12, true);
    assert!(sw(&s).snooping.bindings[&(1, client)].2 > expiry);
    run(&mut s, 16);
    let mut release = DhcpMessage::new(Op::BootRequest, 13, client)
        .with_option(DhcpOption::MessageType(MessageType::Release));
    release.ciaddr = server;
    transmit(&mut s, release.clone(), false);
    assert!(sw(&s).snooping.bindings.contains_key(&(1, client)));
    release.ciaddr = addr;
    transmit(&mut s, release, false);
    assert!(sw(&s).snooping.bindings.is_empty());
    lease(&mut s, 14, false);
    assert!(!sw(&s).snooping.bindings.is_empty());
    config(&mut s, &["int fa0/1", "shutdown", "no shutdown"]);
    assert!(sw(&s).snooping.bindings.is_empty());
    lease(&mut s, 15, false);
    config(&mut s, &["int fa0/1", "switchport access vlan 22"]);
    assert!(sw(&s).snooping.bindings.is_empty());
}

#[test]
fn lease_does_not_follow_a_port_into_a_bundle() {
    let mut s = lab();
    config(&mut s, &["ip dhcp snooping", "ip dhcp snooping vlan 1"]);
    let key = (1, mac(1).0);
    let unrelated = (1, mac(2).0);
    let policy = &mut s
        .net
        .device_as_mut::<Switch>(NodeId(0))
        .unwrap()
        .kernel
        .snooping;
    for (k, i) in [(key, 0), (unrelated, 1)] {
        policy.bindings.insert(
            k,
            (
                "192.0.2.2".parse().unwrap(),
                i,
                std::time::Duration::from_secs(60),
            ),
        );
    }
    config(&mut s, &["int fa0/1", "channel-group 1 mode on"]);
    let leases = &sw(&s).snooping.bindings;
    assert!(!leases.contains_key(&key));
    assert!(leases.contains_key(&unrelated));
}
#[test]
fn active_queries_follow_virtual_time_and_survive_reopen() {
    let mut s = capture_lab();
    config(
        &mut s,
        &[
            "ip igmp snooping",
            "ipv6 mld snooping",
            "ip igmp snooping querier address 10.0.0.5",
            "ipv6 mld snooping querier address fe80::5",
        ],
    );
    for bytes in [s.doc.to_json().into_bytes(), s.doc.to_sbf().unwrap()] {
        let mut r = Studio::open("queries.sund", &bytes).unwrap().0;
        command(&mut r, "enable");
        let queries = |s: &Studio, p: &str| {
            s.net
                .log()
                .entries()
                .filter(|e| {
                    e.node == Some(NodeId(3))
                        && matches!(e.kind, sund_sim::LogKind::FrameRx)
                        && e.text.contains(p)
                })
                .count()
        };
        run(&mut r, 127);
        for p in ["IGMP Query", "MLD Query"] {
            assert_eq!(queries(&r, p), 2, "{p}");
        }
        let q = sund_packet::membership::query(mac(9), "10.0.0.1".parse().unwrap());
        r.net.transmit_as(NodeId(4), 0, q);
        run(&mut r, 130);
        assert_eq!(queries(&r, "IGMP Query"), 3);
        assert_eq!(queries(&r, "MLD Query"), 3);
        config(
            &mut r,
            &[
                "no ip igmp snooping querier",
                "no ipv6 mld snooping querier",
            ],
        );
        run(&mut r, 260);
        assert_eq!(queries(&r, "IGMP Query"), 3);
        assert_eq!(queries(&r, "MLD Query"), 3);
    }
}
