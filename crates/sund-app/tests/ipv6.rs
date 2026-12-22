use sund_app::Studio;
fn lab() -> Studio {
    Studio::open("ipv6.sund", include_bytes!("../../../labs/ipv6.sund"))
        .unwrap()
        .0
}
fn cmd(s: &mut Studio, d: &str, c: &str) -> String {
    let lines = s.terminal(d, c, false).unwrap().output;
    assert!(
        !lines.last().is_some_and(|l| l.contains('%')),
        "{c} {:?}",
        lines.last()
    );
    lines.last().unwrap().clone()
}
fn enable(s: &mut Studio) {
    for (r, route) in [
        ("R0", "ipv6 route 2001:db8:2::/64 2001:db8:12::2"),
        ("R1", "ipv6 route ::/0 2001:db8:12::1"),
    ] {
        for c in ["enable", "conf t", "ipv6 unicast-routing", route, "end"] {
            cmd(s, r, c);
        }
    }
}
#[test]
fn routed_echo_and_replay() {
    let mut s = lab();
    assert!(s.grade().unwrap().contains("Score 2/10"));
    let ping = "ping 2001:db8:2::10";
    assert!(cmd(&mut s, "PC0", ping).contains("Received = 0"));
    enable(&mut s);
    let bytes = s.doc.to_sbf().unwrap();
    let mut copy = Studio::open("ipv6.sbf", &bytes).unwrap().0;
    let mut s = Studio::open("ipv6.sbf", &bytes).unwrap().0;
    for lab in [&mut s, &mut copy] {
        assert!(lab.grade().unwrap().contains("Score 10/10"));
        let result = cmd(lab, "PC0", ping);
        assert!(result.contains("Received = 4"), "{result}");
        for text in [
            "NDP solicitation",
            "NDP advertisement",
            "ICMPv6 echo request",
            "ICMPv6 echo reply",
            "hop limit 62",
        ] {
            assert!(
                lab.net.log().entries().any(|e| e.text.contains(text)),
                "{text}"
            );
        }
        assert!(cmd(lab, "PC0", "show ipv6 neighbors").contains("2001:db8:1::1"));
    }
    assert_eq!(s.view(0)["events"], copy.view(0)["events"]);
    for line in [
        "enable",
        "conf t",
        "no ipv6 route 2001:db8:2::/64 2001:db8:12::2",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    assert!(cmd(&mut s, "PC0", ping).contains("Received = 0"));
}
#[test]
fn missing_neighbor_times_out() {
    let mut s = lab();
    let result = cmd(&mut s, "PC0", "ping 2001:db8:1::99");
    assert!(result.contains("Received = 0"), "{result}");
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("NDP resolution failed"))
    );
    assert!(s.net.stats().events_processed < 500);
}
#[test]
fn slaac_refresh_and_expiry() {
    let mut s = lab();
    enable(&mut s);
    let out = cmd(&mut s, "PC0", "ipconfig /auto6");
    assert!(out.contains("SLAAC assigned 2001:db8:1:"), "{out}");
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("NDP router advertisement"))
    );
    assert!(s.grade().unwrap().contains("Score 10/10"));
    let mut s = Studio::open("v6.sbf", &s.doc.to_sbf().unwrap()).unwrap().0;
    assert!(s.net.run_bounded(std::time::Duration::from_secs(250), 5000));
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:2::10").contains("Received = 4"));
    for line in ["enable", "conf t", "no ipv6 unicast-routing", "end"] {
        cmd(&mut s, "R0", line);
    }
    assert!(s.net.run_bounded(std::time::Duration::from_secs(190), 5000));
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("No IPv6 entries"));
}

#[test]
fn manual_address_overrides_slaac_and_preserves_ipv4() {
    let mut s = lab();
    enable(&mut s);
    cmd(&mut s, "PC0", "ipconfig /ip 192.0.2.5 255.255.255.0");
    cmd(&mut s, "PC0", "ipconfig /auto6");
    cmd(&mut s, "PC0", "ipconfig /ipv6 2001:db8:1::5/64");
    cmd(&mut s, "PC0", "ipconfig /gw6 2001:db8:1::1");
    assert!(
        s.net
            .run_bounded(std::time::Duration::from_secs(200), 10000)
    );
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("2001:db8:1::5/64"));
    let mut restored = Studio::open("dual.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    assert!(
        restored.doc.nodes[0]
            .config
            .iter()
            .any(|l| l.contains("192.0.2.5"))
    );
    assert!(restored.grade().unwrap().contains("Score 10/10"));
}
#[test]
fn router_reload_restores_forwarding_and_rejects_bad_prefix() {
    let mut s = lab();
    enable(&mut s);
    for c in ["copy run start", "reload", "enable"] {
        cmd(&mut s, "R0", c);
    }
    assert!(s.grade().unwrap().contains("Score 10/10"));
    let before = s.doc.nodes[2].config.clone();
    cmd(&mut s, "R0", "conf t");
    let err = s
        .terminal("R0", "ipv6 route 2001:db8:2::1/64 2001:db8:12::2", false)
        .unwrap();
    assert!(err.output.last().unwrap().starts_with('%'));
    assert_eq!(s.doc.nodes[2].config, before);
}

#[test]
fn slaac_detects_a_live_owner_and_recovers_after_readdressing() {
    let mut s = lab();
    enable(&mut s);
    let assigned = cmd(&mut s, "PC0", "ipconfig /auto6");
    let address = assigned.strip_prefix("SLAAC assigned ").unwrap();
    for line in [
        "conf t",
        "int gi0/0",
        &format!("ipv6 address {address}"),
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    let out = cmd(&mut s, "PC0", "ipconfig /auto6");
    assert!(out.contains("SLAAC duplicate address"), "{out}");
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("duplicate"));
    let pc = s
        .net
        .device_as::<sund_devices::Pc>(sund_core::NodeId(0))
        .unwrap()
        .stack
        .v6
        .as_ref()
        .unwrap();
    assert!(pc.addresses.is_empty() && pc.routes.is_empty() && pc.neighbors.is_empty());
    let mut s = Studio::open("conflict.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    assert!(s.net.run_bounded(std::time::Duration::from_secs(10), 5000));
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("duplicate"));
    for line in [
        "enable",
        "conf t",
        "int gi0/0",
        &format!("no ipv6 address {address}"),
        "ipv6 address 2001:db8:1::1/64",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    assert_eq!(cmd(&mut s, "PC0", "ipconfig /auto6"), assigned);
    assert!(s.grade().unwrap().contains("Score 10/10"));
}
#[test]
fn tentative_slaac_never_routes_and_manual_override_cancels_dad() {
    let mut s = lab();
    enable(&mut s);
    cmd(&mut s, "PC0", "ipconfig /auto6");
    let mut s = Studio::open("auto.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    assert!(
        s.net
            .run_bounded(std::time::Duration::from_millis(1500), 5000)
    );
    let pc = s
        .net
        .device_as::<sund_devices::Pc>(sund_core::NodeId(0))
        .unwrap()
        .stack
        .v6
        .as_ref()
        .unwrap();
    assert!(pc.addresses.is_empty() && pc.routes.is_empty());
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("tentative"));
    cmd(&mut s, "PC0", "ipconfig /ipv6 2001:db8:1::123/64");
    assert!(s.net.run_bounded(std::time::Duration::from_secs(200), 5000));
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("2001:db8:1::123/64"));
}

fn dhcp_lab() -> Studio {
    let mut s = lab();
    enable(&mut s);
    for line in [
        "conf t",
        "ipv6 dhcp pool LAN",
        "address prefix 2001:db8:1::/64",
        "exit",
        "int gi0/0",
        "ipv6 dhcp server LAN",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    s
}
fn advance(s: &mut Studio, t: u64) {
    assert!(s.net.run_bounded(std::time::Duration::from_secs(t), 10000));
}
#[test]
fn dhcp6_lease_exchange_routed_ping_renewal_and_replay() {
    let mut s = dhcp_lab();
    let status = cmd(&mut s, "PC0", "ipconfig /dhcp6");
    assert!(
        status.contains("DHCPv6 assigned 2001:db8:1::100/64"),
        "{status}"
    );
    assert!(cmd(&mut s, "R0", "show ipv6 dhcp binding").contains("2001:db8:1::100"));
    assert!(cmd(&mut s, "PC0", "show ipv6 dhcp interface").contains("server"));
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:2::10").contains("Received = 4"));
    let bytes = s.doc.to_sbf().unwrap();
    let mut s = Studio::open("dhcp6.sbf", &bytes).unwrap().0;
    advance(&mut s, 250);
    for kind in ["Solicit", "Advertise", "Request", "Reply", "Renew"] {
        assert!(
            s.net
                .log()
                .entries()
                .any(|e| e.text.contains(&format!("DHCPv6 {kind}"))),
            "{kind}"
        );
    }
    assert!(s.grade().unwrap().contains("Score 10/10"));
}
#[test]
fn dhcp6_server_outage_rebind_expiry_and_recovery() {
    let mut s = dhcp_lab();
    cmd(&mut s, "PC0", "ipconfig /dhcp6");
    for line in ["conf t", "int gi0/0", "no ipv6 dhcp server LAN", "end"] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 100);
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("DHCPv6 Rebind"))
    );
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("::100/64"));
    advance(&mut s, 25);
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("No IPv6 entries"));
    for line in ["conf t", "int gi0/0", "ipv6 dhcp server LAN", "end"] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 45);
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:2::10").contains("Received = 4"));
}

#[test]
fn dhcp6_conflict_declines_address_and_uses_next_available() {
    let mut s = dhcp_lab();
    // Place a second host on the same LAN with the first candidate address.
    let mut doc = s.doc.clone();
    let mut owner = doc.nodes[0].clone();
    owner.name = "Owner".into();
    owner.config = vec!["ipconfig /ipv6 2001:db8:1::100/64".into()];
    doc.nodes.push(owner);
    let mut link = doc.links[0].clone();
    link.a.node = "Owner".into();
    link.b.port = "Fa0/3".into();
    doc.links.push(link);
    s = Studio::open("conflict.sbf", &doc.to_sbf().unwrap())
        .unwrap()
        .0;
    let status = cmd(&mut s, "PC0", "ipconfig /dhcp6");
    assert!(status.contains("::101/64"), "{status}");
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("DHCPv6 Decline"))
    );
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:2::10").contains("Received = 4"));
}
#[test]
fn dhcp6_does_not_supply_a_gateway_or_override_manual_configuration() {
    let mut s = dhcp_lab();
    for line in ["conf t", "no ipv6 unicast-routing", "end"] {
        cmd(&mut s, "R0", line);
    }
    assert!(cmd(&mut s, "PC0", "ipconfig /dhcp6").contains("::100/64"));
    assert!(cmd(&mut s, "PC0", "show ipv6 route").contains("C 2001:db8:1::/64"));
    cmd(&mut s, "PC0", "ipconfig /ipv6 2001:db8:1::7/64");
    advance(&mut s, 200);
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("::7/64"));
    assert!(cmd(&mut s, "R0", "show ipv6 dhcp binding").contains("Pool LAN"));
}

#[test]
fn dhcp6_grade_distinguishes_static_address_and_reacquires_after_save() {
    let mut s = Studio::open("dhcp6.sund", include_bytes!("../../../labs/dhcp6.sund"))
        .unwrap()
        .0;
    assert!(s.grade().unwrap().contains("Score 0/10"));
    for line in [
        "enable",
        "conf t",
        "ipv6 dhcp pool LAN",
        "address prefix 2001:db8:1::/64",
        "exit",
        "int gi0/0",
        "ipv6 dhcp server LAN",
        "end",
        "copy run start",
        "reload",
    ] {
        cmd(&mut s, "R0", line);
    }
    cmd(&mut s, "PC0", "ipconfig /dhcp6");
    let mut copy = Studio::open("dhcp6.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    let score = copy.grade().unwrap();
    assert!(score.contains("Score 10/10"), "{score}");
    cmd(&mut s, "PC0", "ipconfig /ipv6 2001:db8:1::100/64");
    cmd(&mut s, "PC0", "ipconfig /gw6 2001:db8:1::1");
    assert!(s.grade().unwrap().contains("Score 4/10"));
}

#[test]
fn dhcp6_gateway_can_appear_and_expire_independently_of_address() {
    let mut s = dhcp_lab();
    for line in ["conf t", "no ipv6 unicast-routing", "end"] {
        cmd(&mut s, "R0", line);
    }
    cmd(&mut s, "PC0", "ipconfig /dhcp6");
    advance(&mut s, 20);
    assert!(cmd(&mut s, "PC0", "show ipv6 route").contains("C 2001:db8:1::/64"));
    for line in ["conf t", "ipv6 unicast-routing", "end"] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 75);
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:2::10").contains("Received = 4"));
    for line in ["conf t", "no ipv6 unicast-routing", "end"] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 200);
    let pc = s
        .net
        .device_as::<sund_devices::Pc>(sund_core::NodeId(0))
        .unwrap()
        .stack
        .v6
        .as_ref()
        .unwrap();
    assert!(pc.routes.is_empty());
    assert!(pc.addresses.contains_key(&0));
}

#[test]
fn dhcp6_wrong_prefix_and_late_server() {
    let mut s = dhcp_lab();
    for line in [
        "conf t",
        "ipv6 dhcp pool LAN",
        "address prefix 2001:db8:9::/64",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    assert!(cmd(&mut s, "R0", "sh ipv6 dhcp po").contains("prefix mismatch"));
    assert!(cmd(&mut s, "PC0", "ipconfig /dhcp6").contains("pending"));
    for line in [
        "conf t",
        "ipv6 dhcp pool LAN",
        "address prefix 2001:db8:1::/64",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 40);
    assert!(cmd(&mut s, "R0", "show ipv6 dhcp pool").contains("1 active leases"));
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:2::10").contains("Received = 4"));
}

#[test]
fn dhcp6_accepts_a_reply_on_the_final_request_attempt() {
    let mut doc = dhcp_lab().doc;
    doc.nodes[0].config = vec!["ipconfig /dhcp6".into()];
    let mut s = Studio::open("retry.sbf", &doc.to_sbf().unwrap()).unwrap().0;
    for _ in 0..200 {
        s.net.step().unwrap();
        if s.net
            .log()
            .entries()
            .any(|e| e.text.contains("DHCPv6 Advertise"))
        {
            break;
        }
    }
    for line in [
        "enable",
        "conf t",
        "int gi0/0",
        "no ipv6 dhcp server LAN",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 10);
    assert!(cmd(&mut s, "PC0", "show ipv6 dhcp interface").contains("pending"));
    for line in ["conf t", "int gi0/0", "ipv6 dhcp server LAN", "end"] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 12);
    let sent = |kind: &str| {
        s.net
            .log()
            .entries()
            .filter(|e| {
                e.node == Some(sund_core::NodeId(0)) && e.flight.is_some() && e.text.contains(kind)
            })
            .count()
    };
    assert_eq!(sent("DHCPv6 Solicit"), 1);
    assert_eq!(sent("DHCPv6 Request"), 5);
    assert!(cmd(&mut s, "PC0", "show ipv6 dhcp interface").contains("::100"));
}

#[test]
fn ipv6_svis_multiple_prefixes_and_reopen() {
    let mut s = Studio::open("svi.sund", include_bytes!("../../../labs/svi.sund"))
        .unwrap()
        .0;
    for line in [
        "enable",
        "conf t",
        "ipv6 unicast-routing",
        "int vlan 10",
        "ipv6 address 2001:db8:10::1/64",
        "ipv6 address 2001:db8:30::1/64",
        "ipv6 nd ra lifetime 42",
        "no shut",
        "exit",
        "int vlan 20",
        "ipv6 mtu 1300",
        "ipv6 address 2001:db8:20::1/64",
        "no shut",
        "end",
    ] {
        cmd(&mut s, "SW0", line);
    }
    for (pc, v) in [("PC0", 30), ("PC1", 20)] {
        cmd(&mut s, pc, &format!("ipconfig /ipv6 2001:db8:{v}::10/64"));
        cmd(&mut s, pc, &format!("ipconfig /gw6 2001:db8:{v}::1"));
    }
    for _ in 0..2 {
        assert!(
            cmd(&mut s, "PC0", "ping 2001:db8:20::10 size 1400")
                .contains("Packet too big MTU 1300")
        );
        assert!(cmd(&mut s, "PC0", "ping 2001:db8:20::10 size 1300").contains("Echo reply"));
        let trace = s
            .terminal("PC0", "tracert 2001:db8:20::10", false)
            .unwrap()
            .output
            .join("\n");
        assert!(
            trace.contains("1 2001:db8:30::1 Time exceeded")
                && trace.contains("2 2001:db8:20::10 Echo reply"),
            "{trace}"
        );
        let out = cmd(&mut s, "PC0", "ping 2001:db8:20::10");
        assert!(out.contains("Received = 4"), "{out}");
        s = Studio::open("svi.sbf", &s.doc.to_sbf().unwrap()).unwrap().0;
    }
}

#[test]
fn manual_duplicate_is_excluded_and_neighbor_revalidated() {
    let mut s = lab();
    advance(&mut s, 2);
    cmd(&mut s, "PC0", "ipconfig /ipv6 2001:db8:1::1/64");
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("tentative"));
    advance(&mut s, 2);
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("duplicate"));
    assert!(!cmd(&mut s, "PC0", "show ipv6 route").contains("C 2001:db8:1::/64"));
    cmd(&mut s, "PC0", "ipconfig /ipv6 2001:db8:1::42/64");
    let ping = "ping 2001:db8:1::1";
    assert!(cmd(&mut s, "PC0", ping).contains("Received = 4"));
    for _ in 0..2 {
        cmd(&mut s, "PC0", "ping 2001:db8:1::99");
    }
    assert!(cmd(&mut s, "PC0", "show ipv6 neighbors").contains("STALE"));
    assert!(cmd(&mut s, "PC0", ping).contains("Received = 4"));
    assert!(cmd(&mut s, "PC0", "show ipv6 neighbors").contains("DELAY"));
    advance(&mut s, 8);
    assert!(cmd(&mut s, "PC0", "show ipv6 neighbors").contains("REACHABLE"));
}

#[test]
fn periodic_advertisements_reach_a_host_after_solicitations_stop() {
    let mut s = lab();
    enable(&mut s);
    for line in [
        "conf t",
        "int gi0/0",
        "ipv6 nd ra suppress all",
        "ipv6 nd ra lifetime 30",
        "ipv6 nd ra interval 5",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    assert!(cmd(&mut s, "PC0", "ipconfig /auto6").contains("pending"));
    let mut s = Studio::open("ra.sbf", &s.doc.to_sbf().unwrap()).unwrap().0;
    advance(&mut s, 25);
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("No IPv6 entries"));
    for line in [
        "enable",
        "conf t",
        "int gi0/0",
        "no ipv6 nd ra suppress all",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 7);
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:2::10").contains("Received = 4"));
    for line in [
        "conf t",
        "int gi0/0",
        "no ipv6 nd ra interval",
        "ipv6 nd ra suppress all",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 40);
    assert!(!cmd(&mut s, "PC0", "show ipv6 route").contains("S ::/0"));
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:1::1").contains("Received = 4"));
    advance(&mut s, 150);
    assert!(cmd(&mut s, "PC0", "show ipv6 interface brief").contains("No IPv6 entries"));
}

#[test]
fn scoped_link_local_echo_and_dad_conflict() {
    let mut s = lab();
    let mac = s
        .net
        .device_as::<sund_devices::Router>(sund_core::NodeId(2))
        .unwrap()
        .stack
        .interface(0)
        .unwrap()
        .mac;
    let gateway = sund_devices::ipv6::link_local(mac);
    assert!(cmd(&mut s, "PC0", &format!("ping {gateway}")).contains("Received = 4"));
    let mac = s
        .net
        .device_as::<sund_devices::Pc>(sund_core::NodeId(0))
        .unwrap()
        .stack
        .interface(0)
        .unwrap()
        .mac;
    let candidate = sund_devices::ipv6::link_local(mac);
    let mut doc = s.doc.clone();
    doc.nodes[0].config.clear();
    let mut s = Studio::open("ll.sbf", &doc.to_sbf().unwrap()).unwrap().0;
    enable(&mut s);
    for line in [
        "conf t",
        "int gi0/0",
        &format!("ipv6 address {candidate}/64"),
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 2);
    let result = cmd(&mut s, "PC0", "ipconfig /auto6");
    assert!(result.contains("duplicate link-local"), "{result}");
    assert!(!cmd(&mut s, "PC0", "show ipv6 route").contains("S ::/0"));
}

#[test]
fn traceroute_distinguishes_missing_route_and_missing_neighbor() {
    let mut s = lab();
    enable(&mut s);
    let out = cmd(&mut s, "PC0", "tracert 2001:db8:2::99");
    assert!(out.contains("Unreachable code 3"), "{out}");
    for c in [
        "conf t",
        "no ipv6 route 2001:db8:2::/64 2001:db8:12::2",
        "end",
    ] {
        cmd(&mut s, "R0", c);
    }
    let out = cmd(&mut s, "PC0", "tracert 2001:db8:2::99");
    assert!(out.contains("Unreachable code 0"), "{out}");
}

#[test]
fn zero_router_lifetime_withdraws_only_the_sender_and_retains_slaac() {
    let mut doc = lab().doc;
    let mut backup = doc.nodes[2].clone();
    backup.name = "Backup".into();
    backup.config = [
        "ipv6 unicast-routing",
        "interface Gi0/0",
        "ipv6 address 2001:db8:1::2/64",
        "no shutdown",
        "exit",
    ]
    .map(String::from)
    .to_vec();
    doc.nodes.push(backup);
    let mut link = doc.links[0].clone();
    link.a.node = "Backup".into();
    link.a.port = "Gi0/0".into();
    link.b.port = "Fa0/3".into();
    doc.links.push(link);
    let mut s = Studio::open("backup.sbf", &doc.to_sbf().unwrap())
        .unwrap()
        .0;
    enable(&mut s);
    cmd(&mut s, "PC0", "ipconfig /auto6");
    let gateway = |s: &Studio| {
        s.net
            .device_as::<sund_devices::Pc>(sund_core::NodeId(0))
            .unwrap()
            .stack
            .v6
            .as_ref()
            .unwrap()
            .routes
            .values()
            .next()
            .copied()
    };
    let first = gateway(&s).unwrap();
    for (name, id) in [("R0", 2), ("Backup", 5)] {
        let mac = s
            .net
            .device_as::<sund_devices::Router>(sund_core::NodeId(id))
            .unwrap()
            .stack
            .interface(0)
            .unwrap()
            .mac;
        if sund_devices::ipv6::link_local(mac) == first {
            // Replay from the same state with a silent link loss instead of an RA.
            let mut cut = s.net.fork();
            cut.disconnect(sund_core::NodeId(id), 0).unwrap();
            assert!(cut.run_bounded(std::time::Duration::from_secs(61), 10000));
            let _ = sund_devices::ipv6::ping(
                &mut cut,
                sund_core::NodeId(0),
                "2001:db8:2::10".parse().unwrap(),
                1,
            )
            .unwrap();
            assert!(cut.run_bounded(std::time::Duration::from_secs(10), 10000));
            let pc = cut
                .device_as::<sund_devices::Pc>(sund_core::NodeId(0))
                .unwrap();
            let replacement = pc
                .stack
                .v6
                .as_ref()
                .unwrap()
                .routes
                .values()
                .next()
                .unwrap();
            assert_ne!(*replacement, first);
            if name == "Backup" {
                cmd(&mut s, name, "enable");
            }
            for line in [
                "conf t",
                "int gi0/0",
                "ipv6 nd ra lifetime 0",
                "ipv6 nd ra interval 5",
                "end",
            ] {
                cmd(&mut s, name, line);
            }
        }
    }
    advance(&mut s, 7);
    assert_ne!(gateway(&s).unwrap(), first);
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:1::2").contains("Received = 4"));
}

#[test]
fn redirect_shortens_same_lan_path_and_expires() {
    let mut doc = lab().doc;
    let mut peer = doc.nodes[0].clone();
    peer.name = "Peer".into();
    peer.config = vec!["ipconfig /ipv6 2001:db8:1:0:1::10/64".into()];
    doc.nodes.push(peer);
    let mut link = doc.links[0].clone();
    link.a.node = "Peer".into();
    link.b.port = "Fa0/3".into();
    doc.links.push(link);
    let mut s = Studio::open("redirect.sbf", &doc.to_sbf().unwrap())
        .unwrap()
        .0;
    enable(&mut s);
    let mac = s
        .net
        .device_as::<sund_devices::Router>(sund_core::NodeId(2))
        .unwrap()
        .stack
        .interface(0)
        .unwrap()
        .mac;
    let gw = sund_devices::ipv6::link_local(mac);
    cmd(&mut s, "PC0", "ipconfig /ipv6 2001:db8:1::10/80");
    cmd(&mut s, "PC0", &format!("ipconfig /gw6 {gw}"));
    let trace = "tracert 2001:db8:1:0:1::10";
    assert!(cmd(&mut s, "PC0", trace).starts_with("2 "));
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("IPv6 redirect installed"))
    );
    assert!(cmd(&mut s, "PC0", trace).starts_with("1 "));
    advance(&mut s, 601);
    assert!(cmd(&mut s, "PC0", trace).starts_with("2 "));
}

#[test]
fn udp6_echo_across_routed_lan_and_closed_port_error() {
    use std::net::SocketAddrV6;
    use sund_core::NodeId;
    use sund_devices::Pc;
    let mut s = lab();
    enable(&mut s);
    advance(&mut s, 2);
    let remote: SocketAddrV6 = "[2001:db8:2::10]:7".parse().unwrap();
    let pc = s.net.device_as_mut::<Pc>(NodeId(4)).unwrap();
    let server = pc.stack.udp6_echo("[::]:7".parse().unwrap()).unwrap();
    let local = s
        .net
        .act_on_device(NodeId(0), |d, c| {
            let stack = &mut d.as_any_mut().downcast_mut::<Pc>().unwrap().stack;
            let a = stack.udp6_bind("[::]:0".parse().unwrap()).unwrap();
            stack.udp6_connect(a, Some(remote)).unwrap();
            assert!(stack.udp6_send_to(c, a, None, vec![1; 1453]).is_err());
            stack.udp6_send_to(c, a, None, vec![42; 1452]).unwrap();
            a
        })
        .unwrap();
    advance(&mut s, 2);
    let reply = s
        .net
        .device_as_mut::<Pc>(NodeId(0))
        .unwrap()
        .stack
        .udp6_recv_from(local)
        .unwrap();
    assert_eq!(reply.source, remote);
    assert_eq!(reply.destination.port(), local.port());
    assert_eq!(reply.payload, vec![42; 1452]);
    for line in ["conf t", "int gi0/1", "ipv6 mtu 1280", "end"] {
        cmd(&mut s, "R0", line);
    }
    s.net
        .act_on_device(NodeId(0), |d, c| {
            d.as_any_mut()
                .downcast_mut::<Pc>()
                .unwrap()
                .stack
                .udp6_send_to(c, local, None, vec![1; 1452])
                .unwrap()
        })
        .unwrap();
    advance(&mut s, 2);
    s.net
        .act_on_device(NodeId(0), |d, c| {
            let stack = &mut d.as_any_mut().downcast_mut::<Pc>().unwrap().stack;
            let error = stack.udp6_take_error(local).unwrap();
            assert_eq!((error.kind, error.code, error.info), (2, 0, 1280));
            assert!(stack.udp6_send_to(c, local, None, vec![1; 1233]).is_err());
            stack.udp6_send_to(c, local, None, vec![1; 1232]).unwrap();
        })
        .unwrap();
    advance(&mut s, 2);
    assert_eq!(
        s.net
            .device_as_mut::<Pc>(NodeId(0))
            .unwrap()
            .stack
            .udp6_recv_from(local)
            .unwrap()
            .payload
            .len(),
        1232
    );
    assert!(
        s.net
            .device_as_mut::<Pc>(NodeId(4))
            .unwrap()
            .stack
            .udp6_close(server)
    );
    s.net
        .act_on_device(NodeId(0), |d, c| {
            d.as_any_mut()
                .downcast_mut::<Pc>()
                .unwrap()
                .stack
                .udp6_send_to(c, local, None, vec![7])
                .unwrap()
        })
        .unwrap();
    advance(&mut s, 2);
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("ICMPv6 destination unreachable"))
    );

    let stack = &mut s.net.device_as_mut::<Pc>(NodeId(0)).unwrap().stack;
    let error = stack.udp6_take_error(local).unwrap();
    assert_eq!((error.kind, error.code), (1, 4));
    assert!(stack.udp6_take_error(local).is_none());
}

fn host<T>(
    s: &mut Studio,
    id: u32,
    f: impl FnOnce(&mut sund_devices::IpStack, &mut sund_sim::NetCtx) -> T,
) -> T {
    s.net
        .act_on_device(sund_core::NodeId(id), |d, c| {
            f(
                &mut d
                    .as_any_mut()
                    .downcast_mut::<sund_devices::Pc>()
                    .unwrap()
                    .stack,
                c,
            )
        })
        .unwrap()
}
#[test]
fn tcp6_routed_stream_resegments_and_half_closes() {
    use sund_devices::tcp::State;
    let mut s = lab();
    enable(&mut s);
    for line in ["conf t", "int gi0/1", "ipv6 mtu 1280", "end"] {
        cmd(&mut s, "R0", line);
    }
    advance(&mut s, 2);
    let addr = "[::]:8080".parse().unwrap();
    host(&mut s, 4, |ip, _| {
        ip.tcp_listen("0.0.0.0:8080".parse().unwrap(), 1).unwrap();
        ip.tcp6_listen(addr, 2).unwrap();
    });
    let remote = "[2001:db8:2::10]:8080".parse().unwrap();
    let a = host(&mut s, 0, |ip, c| ip.tcp6_connect(c, 0, remote).unwrap());
    advance(&mut s, 1);
    let b = host(&mut s, 4, |ip, _| ip.tcp6_accept(addr).unwrap());
    assert_eq!(a.local, b.peer);
    let bytes = (0..90000).map(|x| x as u8).collect::<Vec<_>>();
    host(&mut s, 0, |ip, c| {
        assert_eq!(ip.tcp_write(c, a, &bytes), Ok(bytes.len()));
        ip.tcp_shutdown(c, a).unwrap()
    });
    advance(&mut s, 3);
    host(&mut s, 4, |ip, c| {
        assert_eq!(ip.tcp_read(c, b, 100000).unwrap(), bytes);
        assert_eq!(ip.tcp_status(b).unwrap().state, State::CloseWait);
        ip.tcp_write(c, b, b"ok").unwrap();
        ip.tcp_shutdown(c, b).unwrap();
        ip.tcp_unlisten(addr);
    });
    advance(&mut s, 2);
    host(&mut s, 0, |ip, c| {
        assert_eq!(ip.tcp_read(c, a, 10).unwrap(), b"ok");
        let st = ip.tcp_status(a).unwrap();
        assert!(st.sack_permitted && st.retransmissions > 0);
        assert_eq!(st.state, State::TimeWait);
    });
    let reset = host(&mut s, 0, |ip, c| ip.tcp6_connect(c, 0, remote).unwrap());
    advance(&mut s, 1);
    assert!(host(&mut s, 0, |ip, _| ip.tcp_status(reset)).is_none());
}

#[test]
fn maximum_fragmented_udp6_and_large_echo_cross_two_routers() {
    let mut s = lab();
    enable(&mut s);
    advance(&mut s, 2);
    host(&mut s, 4, |ip, _| {
        ip.udp6_echo("[::]:7".parse().unwrap()).unwrap()
    });
    let remote = "[2001:db8:2::10]:7".parse().unwrap();
    let bytes = (0..65527).map(|i| i as u8).collect::<Vec<_>>();
    let local = host(&mut s, 0, |ip, c| {
        let a = ip.udp6_bind("[::]:0".parse().unwrap()).unwrap();
        assert!(
            ip.udp6_send_fragmented(c, a, Some(remote), vec![1; 65528])
                .is_err()
        );
        ip.udp6_send_fragmented(c, a, Some(remote), bytes.clone())
            .unwrap();
        a
    });
    advance(&mut s, 3);
    let received = host(&mut s, 0, |ip, _| ip.udp6_recv_from(local)).unwrap();
    assert_eq!(received.payload, bytes);
    assert!(cmd(&mut s, "PC0", "ping 2001:db8:2::10 size 16384").contains("Echo reply"));
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("IPv6 fragment"))
    );
}

#[test]
fn multiple_slaac_prefixes_have_independent_preference_expiry_and_replay() {
    let mut s = lab();
    enable(&mut s);
    for line in [
        "conf t",
        "int gi0/0",
        "ipv6 address 2001:db8:3::1/64",
        "ipv6 nd prefix 2001:db8:1::/64 55 25",
        "ipv6 nd prefix 2001:db8:3::/64 200 120",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    cmd(&mut s, "PC0", "ipconfig /auto6");
    let bytes = s.doc.to_sbf().unwrap();
    for _ in 0..2 {
        let mut s = Studio::open("prefix.sbf", &bytes).unwrap().0;
        advance(&mut s, 4);
        let states = |s: &mut Studio| {
            host(s, 0, |ip, _| {
                let v = ip.v6.as_ref().unwrap();
                v.all()
                    .map(|(_, a)| (a.network().to_string(), v.state(0, a.0)))
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            states(&mut s),
            [
                ("2001:db8:1::/64".into(), "preferred"),
                ("2001:db8:3::/64".into(), "preferred")
            ]
        );
        for line in [
            "enable",
            "conf t",
            "int gi0/0",
            "ipv6 nd ra suppress all",
            "end",
        ] {
            cmd(&mut s, "R0", line);
        }
        advance(&mut s, 30);
        assert_eq!(states(&mut s)[0].1, "deprecated");
        let key = host(&mut s, 0, |ip, c| {
            ip.tcp6_connect(c, 0, "[2001:db8:2::10]:80".parse().unwrap())
                .unwrap()
        });
        assert_eq!(key.local.ip().segments()[2], 3);
        advance(&mut s, 35);
        assert_eq!(states(&mut s), [("2001:db8:3::/64".into(), "preferred")]);
        assert!(cmd(&mut s, "PC0", "ping 2001:db8:3::1").contains("Received = 4"));
        advance(&mut s, 210);
        assert!(states(&mut s).is_empty());
    }
}

#[test]
fn better_router_redirect_scoped_route_replay_and_gateway_change() {
    use sund_core::NodeId;
    use sund_devices::{Router, ipv6::link_local};
    let mut doc = lab().doc;
    doc.links[2].a = sund_topology::Endpoint::new("SW0", "Fa0/3");
    doc.nodes[3].config[1] = "ipv6 address 2001:db8:1::2/64".into();
    let mut s = Studio::open("better.sbf", &doc.to_sbf().unwrap())
        .unwrap()
        .0;
    let ll = |id| {
        link_local(
            s.net
                .device_as::<Router>(NodeId(id))
                .unwrap()
                .stack
                .interface(0)
                .unwrap()
                .mac,
        )
    };
    let (gw, next) = (ll(2), ll(3));
    for line in [
        "enable",
        "conf t",
        "ipv6 unicast-routing",
        &format!("ipv6 route 2001:db8:2::/64 Gi0/0 {next}"),
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    for line in ["enable", "conf t", "ipv6 unicast-routing", "end"] {
        cmd(&mut s, "R1", line);
    }
    cmd(&mut s, "PC0", &format!("ipconfig /gw6 {gw}"));
    let mut s = Studio::open("better.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    let trace = "tracert 2001:db8:2::10";
    let first = cmd(&mut s, "PC0", trace);
    assert!(first.starts_with("3 "), "{first}");
    assert!(cmd(&mut s, "PC0", trace).starts_with("2 "));
    let hop = |s: &mut Studio| {
        host(s, 0, |ip, _| {
            ip.v6
                .as_ref()
                .unwrap()
                .lookup(ip, "2001:db8:2::10".parse().unwrap())
                .unwrap()
                .1
        })
    };
    assert_eq!(hop(&mut s), next);
    cmd(&mut s, "PC0", "ipconfig /gw6 2001:db8:1::1");
    assert_eq!(
        hop(&mut s),
        "2001:db8:1::1".parse::<std::net::Ipv6Addr>().unwrap()
    );
}

fn router_stack<T>(
    s: &mut Studio,
    id: u32,
    f: impl FnOnce(&mut sund_devices::IpStack, &mut sund_sim::NetCtx) -> T,
) -> T {
    s.net
        .act_on_device(sund_core::NodeId(id), |d, c| {
            f(
                &mut d
                    .as_any_mut()
                    .downcast_mut::<sund_devices::Router>()
                    .unwrap()
                    .stack,
                c,
            )
        })
        .unwrap()
}

#[test]
fn link_local_transport_uses_each_routers_own_zone() {
    use sund_devices::ipv6::{endpoint_on, link_local};
    let mut s = lab();
    enable(&mut s);
    advance(&mut s, 3);
    let peer = router_stack(&mut s, 3, |ip, _| {
        let addr = endpoint_on(0, link_local(ip.interface(0).unwrap().mac), 7);
        ip.udp6_echo(addr).unwrap();
        ip.tcp6_listen(addr, 2).unwrap();
        addr
    });
    let (udp, tcp) = router_stack(&mut s, 2, |ip, c| {
        let dst = endpoint_on(1, *peer.ip(), 7);
        let src = endpoint_on(1, link_local(ip.interface(1).unwrap().mac), 8000);
        assert!(ip.udp6_bind(endpoint_on(0, *src.ip(), 8000)).is_err());
        let udp = ip.udp6_bind(src).unwrap();
        assert!(ip.udp6_connect(udp, Some(peer)).is_err());
        ip.udp6_connect(udp, Some(dst)).unwrap();
        ip.udp6_send_fragmented(c, udp, None, vec![9; 3000])
            .unwrap();
        let mut unscoped = dst;
        unscoped.set_scope_id(0);
        assert!(ip.tcp6_connect(c, 0, unscoped).is_err());
        (udp, ip.tcp6_connect(c, 0, dst).unwrap())
    });
    advance(&mut s, 2);
    router_stack(&mut s, 2, |ip, c| {
        let msg = ip.udp6_recv_from(udp).unwrap();
        assert_eq!(msg.source, tcp.peer);
        assert_eq!(msg.destination, udp);
        assert_eq!(msg.payload, vec![9; 3000]);
        assert_eq!(tcp.local.scope_id(), 2);
        assert!(ip.tcp_status(tcp).unwrap().timestamps);
        ip.tcp_write(c, tcp, b"zones").unwrap();
    });
    advance(&mut s, 1);
    router_stack(&mut s, 3, |ip, c| {
        let b = ip.tcp6_accept(peer).unwrap();
        assert_eq!(b.peer.scope_id(), 1);
        assert_eq!(b.local, peer);
        assert_eq!(ip.tcp_read(c, b, 10).unwrap(), b"zones");
    });
}

#[test]
fn jumbo_udp_echo_and_packet_too_big_across_two_routers() {
    let mut s = lab();
    enable(&mut s);
    for r in ["R0", "R1"] {
        for line in [
            "conf t",
            "int gi0/0",
            "ipv6 mtu 1200000",
            "exit",
            "int gi0/1",
            "ipv6 mtu 1200000",
            "end",
        ] {
            cmd(&mut s, r, line);
        }
    }
    for link in &mut s.doc.links {
        link.queue_capacity_bytes = Some(2_000_000);
    }
    let copy = s.doc.to_sbf().unwrap();
    let mut s = Studio::open("jumbo.sbf", &copy).unwrap().0;
    assert!(
        s.net
            .links()
            .iter()
            .all(|l| l.config.queue_capacity_bytes == 2_000_000)
    );
    advance(&mut s, 3);
    let remote = "[2001:db8:2::10]:7".parse().unwrap();
    host(&mut s, 4, |ip, _| {
        ip.with_v6(|v, _| v.mtu.insert(0, 1200000));
        ip.udp6_echo(remote).unwrap();
        ip.tcp6_listen(remote, 1).unwrap();
    });
    let bytes = vec![255; 1048577];
    let a = host(&mut s, 0, |ip, c| {
        let a = ip.udp6_bind("[::]:0".parse().unwrap()).unwrap();
        ip.udp6_connect(a, Some(remote)).unwrap();
        assert!(ip.udp6_send_to(c, a, None, bytes.clone()).is_err());
        ip.with_v6(|v, _| v.mtu.insert(0, 1200000));
        assert!(ip.udp6_send_to(c, a, None, vec![0; 1199945]).is_err());
        ip.udp6_send_to(c, a, None, bytes.clone()).unwrap();
        a
    });
    advance(&mut s, 3);
    host(&mut s, 0, |ip, _| {
        assert_eq!(ip.udp6_recv_from(a).unwrap().payload, bytes);
    });
    let stream = host(&mut s, 0, |ip, c| ip.tcp6_connect(c, 0, remote).unwrap());
    advance(&mut s, 1);
    let accepted = host(&mut s, 4, |ip, _| ip.tcp6_accept(remote).unwrap());
    host(&mut s, 0, |ip, c| {
        ip.tcp_write(c, stream, b"hello").unwrap()
    });
    advance(&mut s, 1);
    host(&mut s, 4, |ip, c| {
        assert_eq!(ip.tcp_read(c, accepted, 5).unwrap(), b"hello")
    });
    advance(&mut s, 1);
    for line in ["enable", "conf t", "int gi0/1", "ipv6 mtu 90000", "end"] {
        cmd(&mut s, "R0", line);
    }
    host(&mut s, 0, |ip, c| {
        ip.tcp_write_urgent(c, stream, &bytes[..120000]).unwrap();
        ip.tcp_write(c, stream, b"tail").unwrap();
        ip.udp6_send_to(c, a, None, bytes.clone()).unwrap()
    });
    advance(&mut s, 2);
    host(&mut s, 0, |ip, c| {
        assert!(ip.tcp_status(stream).unwrap().retransmissions > 0);
        assert_eq!(ip.udp6_take_error(a).unwrap().info, 90000);
        assert!(ip.udp6_send_to(c, a, None, bytes).is_err());
    });
    host(&mut s, 4, |ip, c| {
        assert_eq!(ip.tcp_status(accepted).unwrap().urgent_remaining, 120000);
        assert_eq!(ip.tcp_read(c, accepted, 130000).unwrap(), vec![255; 120000]);
        assert_eq!(ip.tcp_read(c, accepted, 5).unwrap(), b"tail");
    });
}
