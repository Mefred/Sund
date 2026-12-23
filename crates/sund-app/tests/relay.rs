use sund_app::Studio;
fn run(s: &mut Studio, node: &str, line: &str) -> String {
    let out = s.terminal(node, line, false).unwrap().output;
    assert!(
        !out.last().is_some_and(|l| l.starts_with('%')),
        "{line} {:?}",
        out.last()
    );
    out.join("\n")
}
#[test]
fn relay() {
    let mut s = Studio::relay_lab().unwrap();
    assert!(s.grade().unwrap().contains("Score 0/10"));
    for line in [
        "enable",
        "conf t",
        "interface gi0/0",
        "ip helper-address 192.0.2.2",
        "end",
    ] {
        run(&mut s, "R0", line);
    }
    let report = s.grade().unwrap();
    assert!(report.contains("Score 10/10"), "{report}");
    assert!(
        run(&mut s, "R0", "show ip dhcp relay")
            .contains("GigabitEthernet0/0 helper address 192.0.2.2")
    );
    assert!(run(&mut s, "R0", "show run").contains("ip helper-address 192.0.2.2"));
    let mut s = Studio::open("relay.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    let out = run(&mut s, "PC0", "ipconfig /dhcp");
    assert!(out.contains("10.10.0.2"), "{out}");
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("giaddr 10.10.0.1"))
    );
    assert!(run(&mut s, "R1", "show ip dhcp binding").contains("10.10.0.2"));
    assert!(run(&mut s, "PC0", "ping library.example").ends_with("(0% loss)"));
    for line in [
        "enable",
        "conf t",
        "interface gi0/0",
        "no ip helper-address 192.0.2.2",
        "end",
    ] {
        run(&mut s, "R0", line);
    }
    assert!(s.grade().unwrap().contains("Score 0/10"));
}
#[test]
fn snooping_across_relay() {
    let mut s = Studio::relay_lab().unwrap();
    for line in [
        "enable",
        "conf t",
        "int gi0/0",
        "ip helper-address 192.0.2.2",
        "end",
    ] {
        run(&mut s, "R0", line);
    }
    for line in [
        "enable",
        "conf t",
        "ip dhcp snooping",
        "ip dhcp snooping vlan 1",
        "end",
    ] {
        run(&mut s, "SW0", line);
    }
    assert!(s.grade().unwrap().contains("Score 0/10"));
    let out = run(&mut s, "PC0", "ipconfig /dhcp");
    assert!(out.contains("DHCP failed"), "{out}");
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("server traffic on untrusted port"))
    );
    for line in ["conf t", "int gi0/1", "ip dhcp snooping trust", "end"] {
        run(&mut s, "SW0", line);
    }
    assert!(run(&mut s, "SW0", "show run").contains("ip dhcp snooping trust"));
    let mut s = Studio::open("snoop.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    assert!(s.grade().unwrap().contains("Score 10/10"));
    assert!(run(&mut s, "PC0", "ipconfig /dhcp").contains("10.10.0.2"));
    let leases = run(&mut s, "SW0", "show ip dhcp snooping binding");
    assert!(
        leases.contains("10.10.0.2 VLAN 1 FastEthernet0/1"),
        "{leases}"
    );
    for line in [
        "enable",
        "conf t",
        "int gi0/1",
        "no ip dhcp snooping trust",
        "end",
    ] {
        run(&mut s, "SW0", line);
    }
    assert!(s.grade().unwrap().contains("Score 0/10"));
}

#[test]
fn guarded_access_uses_real_relay_bindings_and_invalidates_on_disconnect() {
    use sund_core::NodeId;
    use sund_packet::{
        EtherType, Frame, MacAddr,
        arp::ArpPacket,
        ipv4::{Ipv4Packet, Ipv4Protocol},
        ipv6::Packet,
    };
    let mut s = Studio::relay_lab().unwrap();
    for line in [
        "enable",
        "conf t",
        "int gi0/0",
        "ip helper-address 192.0.2.2",
        "end",
    ] {
        run(&mut s, "R0", line);
    }
    for line in [
        "enable",
        "conf t",
        "ip dhcp snooping",
        "ip dhcp snooping vlan 1",
        "ip dhcp snooping information option",
        "ip arp inspection vlan 1",
        "int gi0/1",
        "ip arp inspection trust",
        "ip dhcp snooping trust",
        "exit",
        "int fa0/1",
        "ip verify source",
        "ipv6 nd raguard",
        "ip dhcp snooping limit rate 10",
        "end",
    ] {
        run(&mut s, "SW0", line);
    }
    for file in [s.doc.to_json().into_bytes(), s.doc.to_sbf().unwrap()] {
        let mut s = Studio::open("guard.sund", &file).unwrap().0;
        let grade = s.grade().unwrap();
        assert!(grade.contains("Score 10/10"), "{grade}");
        run(&mut s, "SW0", "enable");
        assert!(run(&mut s, "PC0", "ipconfig /dhcp").contains("10.10.0.2"));
        let status = run(&mut s, "SW0", "show ip dhcp snooping binding");
        assert!(
            status.contains("Option 82 inserted: 2") && status.contains("Option 82 stripped: 2"),
            "{status}"
        );
        let bad = "10.10.0.98".parse().unwrap();
        let gw = "10.10.0.1".parse().unwrap();
        let mac = sund_devices::interface_mac(NodeId(0), 0);
        let arp = ArpPacket::request(mac, bad, gw);
        let ip = Ipv4Packet::new(bad, gw, Ipv4Protocol::Icmp, vec![0; 8]);
        let ra = Packet::icmp(
            "fe80::1".parse().unwrap(),
            "ff02::1".parse().unwrap(),
            255,
            134,
            &[0; 12],
        );
        for (ty, bytes, reason) in [
            (EtherType::Arp, arp.encode(), "DAI invalid sender"),
            (
                EtherType::Ipv4,
                ip.encode(),
                "IP Source Guard unbound source",
            ),
            (
                EtherType::Ipv6,
                ra.encode().unwrap(),
                "RA Guard router advertisement",
            ),
        ] {
            s.net
                .transmit_as(NodeId(0), 0, Frame::new(MacAddr([255; 6]), mac, ty, bytes));
            assert!(s.net.run_bounded(std::time::Duration::from_secs(1), 1000));
            assert!(
                s.net.log().entries().any(|e| e.text.contains(reason)),
                "{reason}"
            );
        }
        assert!(run(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
        s.net.disconnect(NodeId(0), 0).unwrap();
        assert!(
            s.net
                .device_as::<sund_devices::Switch>(NodeId(1))
                .unwrap()
                .kernel
                .snooping
                .bindings
                .is_empty()
        );
    }
}

#[test]
fn guarded_lab_requires_active_binding_and_discovery() {
    let mut s = Studio::guarded_lab().unwrap();
    for c in [
        "enable",
        "conf t",
        "lldp run",
        "ip dhcp snooping",
        "ip dhcp snooping vlan 1",
        "ip arp inspection vlan 1",
        "int gi0/1",
        "ip dhcp snooping trust",
        "ip arp inspection trust",
        "exit",
        "int fa0/1",
        "switchport port-security",
        "ip verify source",
        "end",
    ] {
        run(&mut s, "SW0", c);
    }
    let partial = s.grade().unwrap();
    assert!(partial.contains("Score 6/10"), "{partial}");
    for c in ["conf t", "int fa0/1", "ipv6 nd raguard", "end"] {
        run(&mut s, "SW0", c);
    }
    for bytes in [
        s.snapshot().to_json().into_bytes(),
        s.snapshot().to_sbf().unwrap(),
    ] {
        let mut s = Studio::open("guarded.sund", &bytes).unwrap().0;
        let report = s.grade().unwrap();
        assert!(report.contains("Score 10/10"), "{report}");
    }
}
