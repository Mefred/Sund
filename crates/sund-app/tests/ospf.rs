use std::time::Duration;
use sund_app::Studio;
use sund_core::NodeId;
use sund_devices::{RouteKind, Router};
fn cmd(s: &mut Studio, n: &str, c: &str) -> String {
    let lines = s.terminal(n, c, false).unwrap().output;
    let start = lines
        .iter()
        .rposition(|l| l.ends_with(&format!(" {c}")))
        .unwrap();
    let output = lines[start + 1..].join("\n");
    assert!(!output.lines().any(|l| l.starts_with('%')), "{c}: {output}");
    output
}
fn configured() -> Studio {
    let mut s = Studio::open("ospf.sund", include_bytes!("../../../labs/ospf.sund"))
        .unwrap()
        .0;
    assert!(s.grade().unwrap().contains("Score 0/10"));
    for i in 0..3 {
        let addr = i + 1;
        for line in [
            "enable",
            "conf t",
            &format!("router ospf {addr}"),
            &format!("router-id {addr}.{addr}.{addr}.{addr}"),
            "net 192.0.2.0 0.0.0.255 area 0",
            "network 10.0.0.0 0.255.255.255 area 0",
            "end",
        ] {
            cmd(&mut s, &format!("R{i}"), line);
        }
    }
    s
}
fn run(s: &mut Studio, t: u64) {
    assert!(s.net.run_bounded(Duration::from_secs(t), 20000));
}
#[test]
fn forwards_after_convergence() {
    let s = configured();
    let bytes = s.doc.to_sbf().unwrap();
    let mut s = Studio::open("lab.sbf", &bytes).unwrap().0;
    let mut copy = Studio::open("lab.sbf", &bytes).unwrap().0;
    let report = s.grade().unwrap();
    assert!(report.contains("Score 10/10"), "{report}");
    run(&mut s, 8);
    run(&mut copy, 8);
    assert_eq!(s.view(0)["events"], copy.view(0)["events"]);
    assert!(cmd(&mut s, "R0", "show ip route").contains("O    10.2.0.0/24 [110/3] via 192.0.2.2"));
    assert_eq!(
        cmd(&mut s, "R1", "sh ip ospf nei").matches("Full").count(),
        2
    );
    assert!(cmd(&mut s, "R0", "sh ip ospf database").contains("3.3.3.3"));
    assert!(cmd(&mut s, "PC0", "ping 10.2.0.10").contains("Received = 4"));
    for c in [
        "enable",
        "conf t",
        "int gi0/1",
        "ip ospf cost 25",
        "end",
        "copy run start",
        "reload",
        "enable",
    ] {
        cmd(&mut s, "R0", c);
    }
    run(&mut s, 30);
    let routes = cmd(&mut s, "R0", "show ip route");
    assert!(routes.contains("[110/27]"), "{routes}");
    assert!(cmd(&mut s, "PC0", "ping 10.2.0.10").contains("Received = 4"));
}
#[test]
fn withdrawal_and_recovery() {
    let mut s = configured();
    run(&mut s, 8);
    for c in [
        "conf t",
        "router ospf 3",
        "no network 10.0.0.0 0.255.255.255 area 0",
        "end",
    ] {
        cmd(&mut s, "R2", c);
    }
    run(&mut s, 5);
    assert!(
        s.net
            .device_as::<Router>(NodeId(0))
            .unwrap()
            .stack
            .lookup_route("10.2.0.10".parse().unwrap())
            .is_none()
    );
    assert!(cmd(&mut s, "PC0", "ping 10.2.0.10").contains("Received = 0"));
    for c in [
        "conf t",
        "router ospf 3",
        "network 10.0.0.0 0.255.255.255 area 0",
        "end",
    ] {
        cmd(&mut s, "R2", c);
    }
    run(&mut s, 6);
    assert_eq!(
        s.net
            .device_as::<Router>(NodeId(0))
            .unwrap()
            .stack
            .lookup_route("10.2.0.10".parse().unwrap())
            .unwrap()
            .kind,
        RouteKind::Ospf
    );
}
#[test]
fn acl_blocks_hellos_and_static_does_not_earn_protocol_credit() {
    let mut s = configured();
    for c in [
        "conf t",
        "access-list 110 deny ospf any any",
        "access-list 110 permit ip any any",
        "int gi0/1",
        "ip access-group 110 in",
        "end",
    ] {
        cmd(&mut s, "R0", c);
    }
    run(&mut s, 50);
    assert!(cmd(&mut s, "R0", "show ip access-lists").contains("deny ospf any any"));
    assert!(s.grade().unwrap().contains("Score 0/10"));
    for c in ["conf t", "int gi0/1", "no ip access-group 110 in", "end"] {
        cmd(&mut s, "R0", c);
    }
    assert!(s.grade().unwrap().contains("Score 10/10"));
    for c in ["conf t", "ip route 10.2.0.0 255.255.255.0 192.0.2.2", "end"] {
        cmd(&mut s, "R0", c);
    }
    let r = s.grade().unwrap();
    assert!(r.contains("Score 4/10"), "{r}");
}

#[test]
fn passive_lan_stays_advertised_and_transit_recovers() {
    let mut s = configured();
    for line in ["conf t", "router ospf 1", "passive-interface Gi0/0", "end"] {
        cmd(&mut s, "R0", line);
    }
    let mut s = Studio::open("lab.sbf", &s.doc.to_sbf().unwrap()).unwrap().0;
    cmd(&mut s, "R0", "enable");
    assert!(cmd(&mut s, "R0", "show ip ospf").contains("Passive interface GigabitEthernet0/0"));
    run(&mut s, 12);
    assert!(s.grade().unwrap().contains("Score 10/10"));
    for (command, up) in [
        ("passive-interface Gi0/1", false),
        ("no passive-interface Gi0/1", true),
    ] {
        for line in ["conf t", "router ospf 1", command, "end"] {
            cmd(&mut s, "R0", line);
        }
        run(&mut s, 50);
        assert_eq!(
            cmd(&mut s, "R0", "show ip ospf neighbor").contains("Full"),
            up
        );
        assert_eq!(
            cmd(&mut s, "R0", "show ip route").contains("O    10.2.0.0/24"),
            up
        );
    }
}

#[test]
fn shared_transit_independent_adjacencies_and_recovery() {
    let mut s = Studio::open(
        "multipoint.sund",
        include_bytes!("../../../labs/multipoint.sund"),
    )
    .unwrap()
    .0;
    for i in 0..3 {
        let router = format!("R{i}");
        for c in [
            "enable",
            "conf t",
            "router ospf 1",
            "network 0.0.0.0 255.255.255.255 area 0",
            "exit",
            if i == 0 { "int gi0/1" } else { "int gi0/0" },
            "ip ospf network point-to-multipoint",
            "end",
        ] {
            cmd(&mut s, &router, c);
        }
    }
    let bytes = s.doc.to_sbf().unwrap();
    let mut s = Studio::open("shared.sbf", &bytes).unwrap().0;
    run(&mut s, 15);
    for r in ["R0", "R1", "R2"] {
        let table = cmd(&mut s, r, "show ip ospf neighbor");
        assert_eq!(table.matches("Full").count(), 2, "{r} {table}");
    }
    let routes = cmd(&mut s, "R0", "show ip route");
    assert!(routes.contains("192.0.2.3/32 [110/1]"), "{routes}");
    let report = s.grade().unwrap();
    assert!(report.contains("Score 10/10"), "{report}");
    s.net.disconnect(NodeId(1), 0).unwrap();
    run(&mut s, 45);
    let routes = cmd(&mut s, "R0", "show ip route");
    assert!(!routes.contains("10.3.0.0/24"), "{routes}");
    assert!(routes.contains("via 192.0.2.3"), "{routes}");
    assert!(cmd(&mut s, "PC0", "ping 10.2.0.10").contains("Received = 4"));
    s.net
        .connect(
            (NodeId(1), 0),
            (NodeId(5), 1),
            sund_sim::LinkConfig::ethernet(100000000),
        )
        .unwrap();
    run(&mut s, 20);
    assert_eq!(
        cmd(&mut s, "R0", "show ip ospf neighbor")
            .matches("Full")
            .count(),
        2
    );
    assert!(cmd(&mut s, "R0", "show ip route").contains("via 192.0.2.2"));

    for c in ["enable", "conf t", "int gi0/1", "no ip ospf network", "end"] {
        cmd(&mut s, "R0", c);
    }
    run(&mut s, 20);
    assert!(
        cmd(&mut s, "R0", "show ip ospf neighbor")
            .matches("Full")
            .count()
            <= 1
    );
    assert!(!cmd(&mut s, "R0", "show ip ospf").contains("point-to-multipoint"));
    for c in [
        "conf t",
        "int gi0/1",
        "ip ospf network point-to-multipoint",
        "end",
    ] {
        cmd(&mut s, "R0", c);
    }
    run(&mut s, 30);
    assert_eq!(
        cmd(&mut s, "R0", "show ip ospf neighbor")
            .matches("Full")
            .count(),
        2
    );
}

#[test]
fn mismatched_timers_and_fast_dead_interval() {
    let mut s = configured();
    run(&mut s, 12);
    let route = |s: &mut Studio| cmd(s, "R0", "show ip route").contains("via 192.0.2.2");
    assert!(route(&mut s));
    for c in [
        "conf t",
        "int gi0/1",
        "ip ospf hello-interval 2",
        "ip ospf dead-interval 8",
        "end",
    ] {
        cmd(&mut s, "R0", c);
    }
    run(&mut s, 45);
    assert!(!route(&mut s));
    for c in ["conf t", "int gi0/0", "ip ospf hello-interval 2", "end"] {
        cmd(&mut s, "R1", c);
    }
    run(&mut s, 12);
    assert!(!route(&mut s));
    for c in ["conf t", "int gi0/0", "ip ospf dead-interval 8", "end"] {
        cmd(&mut s, "R1", c);
    }
    run(&mut s, 12);
    assert!(route(&mut s));
    let bytes = s.doc.to_sbf().unwrap();
    let mut s = Studio::open("timers.sbf", &bytes).unwrap().0;
    run(&mut s, 15);
    assert!(cmd(&mut s, "R0", "show ip ospf").contains("Hello 2s Dead 8s"));
    assert!(route(&mut s));
    s.net.disconnect(NodeId(0), 1).unwrap();
    run(&mut s, 4);
    assert!(route(&mut s));
    run(&mut s, 5);
    assert!(!route(&mut s));
}

fn broadcast_lab() -> Studio {
    let mut s = Studio::open(
        "broadcast.sund",
        include_bytes!("../../../labs/broadcast.sund"),
    )
    .unwrap()
    .0;
    for (i, priority) in [0, 100, 0, 50].into_iter().enumerate() {
        for c in [
            "enable",
            "conf t",
            "router ospf 1",
            "network 0.0.0.0 255.255.255.255 area 0",
            "exit",
            if i == 0 { "int gi0/1" } else { "int gi0/0" },
            "ip ospf network broadcast",
            &format!("ip ospf priority {priority}"),
            "ip ospf hello-interval 2",
            "ip ospf dead-interval 8",
            "end",
        ] {
            cmd(&mut s, &format!("R{i}"), c);
        }
    }
    Studio::open("broadcast.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0
}
#[test]
fn broadcast_election_transit_and_promotion() {
    let mut s = broadcast_lab();
    run(&mut s, 4);
    assert!(cmd(&mut s, "R1", "show ip ospf").contains("Waiting"));
    run(&mut s, 20);
    for r in ["R0", "R1", "R2", "R3"] {
        let state = cmd(&mut s, r, "show ip ospf");
        assert!(state.contains("DR 192.0.2.2 BDR 192.0.2.4"), "{r}: {state}");
        let table = cmd(&mut s, r, "show ip ospf neighbor");
        assert_eq!(
            table.matches("Full").count(),
            if r == "R0" || r == "R2" { 2 } else { 3 },
            "{r}: {table}"
        );
    }
    assert!(cmd(&mut s, "R0", "show ip ospf neighbor").contains("2-Way"));
    let db = cmd(&mut s, "R0", "show ip ospf database");
    assert!(db.contains("Network-LSA 192.0.2.2"), "{db}");
    let routes = cmd(&mut s, "R0", "show ip route");
    assert!(
        routes.contains("10.2.0.0/24 [110/2] via 192.0.2.3"),
        "{routes}"
    );
    let report = s.grade().unwrap();
    assert!(report.contains("Score 10/10"), "{report}");
    s.net.disconnect(NodeId(1), 0).unwrap();
    run(&mut s, 18);
    let state = cmd(&mut s, "R0", "show ip ospf");
    assert!(state.contains("DR 192.0.2.4 BDR 0.0.0.0"), "{state}");
    let routes = cmd(&mut s, "R0", "show ip route");
    assert!(!routes.contains("10.3.0.0/24"), "{routes}");
    assert!(cmd(&mut s, "PC0", "ping 10.2.0.10").contains("Received = 4"));
    s.net
        .connect(
            (NodeId(1), 0),
            (NodeId(5), 1),
            sund_sim::LinkConfig::ethernet(100000000),
        )
        .unwrap();
    run(&mut s, 28);
    let state = cmd(&mut s, "R0", "show ip ospf");
    assert!(state.contains("DR 192.0.2.4 BDR 192.0.2.2"), "{state}");
    assert!(cmd(&mut s, "R0", "show ip route").contains("10.3.0.0/24"));

    let score = s.grade().unwrap();
    assert!(score.contains("Score 6/10"), "{score}");
}

#[test]
fn priority_zero_and_router_id_tie_break() {
    let mut s = broadcast_lab();
    for i in [1, 3] {
        for c in ["enable", "conf t", "int gi0/0", "ip ospf priority 0", "end"] {
            cmd(&mut s, &format!("R{i}"), c);
        }
    }
    run(&mut s, 20);
    let table = cmd(&mut s, "R0", "show ip ospf neighbor");
    assert_eq!(table.matches("2-Way").count(), 3, "{table}");
    assert!(!cmd(&mut s, "R0", "show ip ospf database").contains("Network-LSA"));
    assert!(s.grade().unwrap().contains("Score 0/10"));
    for i in [1, 3] {
        for c in ["conf t", "int gi0/0", "no ip ospf priority", "end"] {
            cmd(&mut s, &format!("R{i}"), c);
        }
    }
    run(&mut s, 25);
    let state = cmd(&mut s, "R0", "show ip ospf");
    assert!(state.contains("DR 192.0.2.4 BDR 192.0.2.2"), "{state}");
}

fn change_lan_cost(s: &mut Studio) {
    for c in ["enable", "conf t", "int gi0/0", "ip ospf cost 12", "end"] {
        cmd(s, "R0", c);
    }
}

#[test]
fn broadcast_flood_once_per_segment() {
    let mut s = broadcast_lab();
    run(&mut s, 30);
    let start = s.net.log().total();
    change_lan_cost(&mut s);
    run(&mut s, 12);
    let frames: Vec<_> = s
        .net
        .log()
        .since(start)
        .filter(|e| {
            e.flight.is_some()
                && e.node != Some(NodeId(5))
                && e.text.contains("OSPF LS Update 192.0.2.1 ")
        })
        .map(|e| e.text.clone())
        .collect();
    assert_eq!(frames.len(), 2, "{frames:#?}");
    assert!(
        frames[0].contains("192.0.2.1 -> 224.0.0.6 ttl 1"),
        "{frames:#?}"
    );
    assert!(
        frames[1].contains("192.0.2.2 -> 224.0.0.5 ttl 1"),
        "{frames:#?}"
    );
    assert!(s.net.log().since(start).any(|e| e.node == Some(NodeId(2))
        && e.flight.is_some()
        && e.text.contains("OSPF LS Ack")
        && e.text.contains("-> 224.0.0.6 ")));
    let routes = cmd(&mut s, "R2", "show ip route");
    assert!(
        routes.contains("10.1.0.0/24 [110/13] via 192.0.2.1"),
        "{routes}"
    );
    for r in [0, 1, 2, 6] {
        let p = s
            .net
            .device_as::<Router>(NodeId(r))
            .unwrap()
            .stack
            .ospf
            .as_ref()
            .unwrap();
        assert!(p.neighbors.values().all(|n| n.retransmission_count() == 0));
    }
}

#[test]
fn broadcast_loss_repaired_by_unicast() {
    let mut s = broadcast_lab();
    run(&mut s, 30);
    // R2 misses the DR's flood. Remove the filter before the dead timer.
    for c in [
        "enable",
        "conf t",
        "access-list 110 deny ospf host 192.0.2.2 host 224.0.0.5",
        "access-list 110 permit ip any any",
        "int gi0/0",
        "ip access-group 110 in",
        "end",
    ] {
        cmd(&mut s, "R2", c);
    }
    change_lan_cost(&mut s);
    run(&mut s, 4);
    let routes = cmd(&mut s, "R2", "show ip route");
    assert!(routes.contains("10.1.0.0/24 [110/2]"), "{routes}");
    for c in ["conf t", "int gi0/0", "no ip access-group 110 in", "end"] {
        cmd(&mut s, "R2", c);
    }
    let start = s.net.log().total();
    run(&mut s, 6);
    assert!(s.net.log().since(start).any(|e| e.flight.is_some()
        && e.text.contains("-> 192.0.2.3 ttl 1")
        && e.text.contains("OSPF LS Update 192.0.2.1 ")));
    let routes = cmd(&mut s, "R2", "show ip route");
    assert!(routes.contains("10.1.0.0/24 [110/13]"), "{routes}");
    assert_eq!(
        cmd(&mut s, "R2", "show ip ospf neighbor")
            .matches("Full")
            .count(),
        2
    );
}

#[test]
fn broadcast_partition_and_merge() {
    let doc = Studio::open(
        "partition.sund",
        include_bytes!("../../../labs/partition.sund"),
    )
    .unwrap()
    .0
    .doc;
    let mut s = Studio::open("partition.sbf", &doc.to_sbf().unwrap())
        .unwrap()
        .0;
    run(&mut s, 65);
    let initial = s.grade().unwrap();
    assert!(initial.contains("Score 10/10"), "{initial}");
    for _ in 0..2 {
        s.net.disconnect(NodeId(5), 4).unwrap();
        run(&mut s, 22);
        for (r, dr) in [("R0", "192.0.2.2"), ("R2", "192.0.2.4")] {
            let state = cmd(&mut s, r, "show ip ospf");
            assert!(
                state.contains(&format!("DR {dr} BDR 0.0.0.0")),
                "{r}: {state}"
            );
        }
        assert!(!cmd(&mut s, "R0", "show ip route").contains("10.2.0.0/24"));
        assert!(cmd(&mut s, "PC0", "ping 10.2.0.10").contains("Received = 0"));
        s.net
            .connect(
                (NodeId(5), 4),
                (NodeId(7), 4),
                sund_sim::LinkConfig::ethernet(100000000),
            )
            .unwrap();
        run(&mut s, 65);
        for r in ["R0", "R1", "R2", "R3"] {
            let state = cmd(&mut s, r, "show ip ospf");
            assert!(state.contains("DR 192.0.2.2 BDR 192.0.2.4"), "{r}: {state}");
            let db = cmd(&mut s, r, "show ip ospf database");
            assert_eq!(db.matches("Network-LSA").count(), 1, "{r}: {db}");
            let adj = cmd(&mut s, r, "show ip ospf neighbor detail");
            assert_eq!(
                adj.matches("Full").count(),
                if matches!(r, "R1" | "R3") { 3 } else { 2 },
                "{r}: {adj}"
            );
            assert!(
                !adj.lines()
                    .any(|l| l.contains("Retransmission queue") && !l.ends_with("queue 0")),
                "{adj}"
            );
        }
        assert!(cmd(&mut s, "PC0", "ping 10.2.0.10").contains("Received = 4"));
    }
}
