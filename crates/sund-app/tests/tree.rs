use std::time::Duration;
use sund_app::Studio;
use sund_core::NodeId;
use sund_devices::Switch;
fn lab() -> Studio {
    Studio::open(
        "triangle.sund",
        include_bytes!("../../../labs/triangle.sund"),
    )
    .unwrap()
    .0
}
fn cmd(s: &mut Studio, name: &str, command: &str) -> String {
    let out = s.terminal(name, command, false).unwrap().output;
    assert!(
        !out.last().is_some_and(|l| l.starts_with('%')),
        "{command} {:?}",
        out.last()
    );
    out.join("\n")
}
fn run(s: &mut Studio, t: u64) {
    assert!(s.net.run_bounded(Duration::from_secs(t), 5000));
}
fn state(s: &Studio, port: u16) -> String {
    s.tree_label(NodeId(2), port).unwrap()
}
fn solve(s: &mut Studio) {
    for line in ["enable", "conf t", "span pri 4096", "end"] {
        cmd(s, "SW0", line);
    }
}
#[test]
fn converge_grade_and_replay() {
    let mut s = lab();
    assert!(s.grade().unwrap().contains("Score 4/10"));
    assert_eq!(s.net.stats().events_processed, 0);
    solve(&mut s);
    run(&mut s, 2);
    assert!(state(&s, 1).contains("Listening"));
    run(&mut s, 15);
    assert!(state(&s, 1).contains("Learning"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 0"));
    run(&mut s, 15);
    assert!(state(&s, 0).contains("Alternate · Blocking"));
    assert!(state(&s, 1).contains("Root · Forwarding"));
    assert!(cmd(&mut s, "SW0", "sh span").contains("This bridge is the root"));
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.flight.is_some() && e.text.contains("STP BPDU"))
    );
    let bytes = s.doc.to_sbf().unwrap();
    let mut restored = Studio::open("lab.sbf", &bytes).unwrap().0;
    let report = restored.grade().unwrap();
    assert!(report.contains("Score 10/10") && report.contains("port held by STP"));
    let mut copy = Studio::open("lab.sbf", &bytes).unwrap().0;
    run(&mut restored, 60);
    run(&mut copy, 60);
    assert!(restored.view(0)["events"] == copy.view(0)["events"]);
    assert!(cmd(&mut restored, "PC0", "ping 192.0.2.2").contains("Received = 4"));
}
#[test]
fn failover_and_repair() {
    let mut s = lab();
    solve(&mut s);
    run(&mut s, 60);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
    for line in ["enable", "conf t", "int fa0/2", "shutdown", "end"] {
        cmd(&mut s, "SW2", line);
    }
    run(&mut s, 3);
    assert!(state(&s, 0).contains("Listening"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(100% loss)"));
    run(&mut s, 60);
    assert!(state(&s, 0).contains("Root · Forwarding"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    for line in ["conf t", "int fa0/2", "no shut", "end"] {
        cmd(&mut s, "SW2", line);
    }
    run(&mut s, 60);
    assert!(state(&s, 0).contains("Alternate · Blocking"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    s.net.disconnect(NodeId(0), 1).unwrap();
    run(&mut s, 60);
    assert!(state(&s, 0).contains("Root · Forwarding"));
    assert_eq!(
        s.net
            .device_as::<Switch>(NodeId(2))
            .unwrap()
            .kernel
            .tree
            .cost,
        38
    );
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
}

#[test]
fn restore_after_rewire() {
    let mut s = lab();
    solve(&mut s);
    run(&mut s, 40);
    let before = s.net.snapshot();
    let old = s.net.disconnect(NodeId(0), 1).unwrap();
    run(&mut s, 60);
    assert!(state(&s, 0).contains("Forwarding"));
    s.net.restore(before);
    assert_eq!(s.net.link_on_port(NodeId(0), 1), Some(old));
    assert!(state(&s, 0).contains("Blocking"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
}

#[test]
fn path_cost_changes_the_forwarding_tree() {
    let mut s = lab();
    solve(&mut s);
    run(&mut s, 45);
    assert!(state(&s, 0).contains("Alternate"));
    for line in ["enable", "conf t", "int fa0/2", "span cost 100", "end"] {
        cmd(&mut s, "SW2", line);
    }
    run(&mut s, 60);
    assert!(state(&s, 1).contains("Alternate"));
    assert!(state(&s, 0).contains("Root · Forwarding"));
    let mut copy = Studio::open("test.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    run(&mut copy, 60);
    assert_eq!(state(&copy, 1), state(&s, 1));
    for line in ["conf t", "int fa0/2", "no span cost", "end"] {
        cmd(&mut s, "SW2", line);
    }
    run(&mut s, 60);
    assert!(state(&s, 0).contains("Alternate"));
}

#[test]
fn completion_tracks_hardware() {
    let mut s = lab();
    s.edit(sund_app::Edit::Add {
        model: "router".into(),
        x: 100,
        y: 100,
    })
    .unwrap();
    let switch = s.terminal("SW0", "show span", true).unwrap().completion;
    let router = s.terminal("R0", "show span", true).unwrap().completion;
    assert_ne!(switch, router);
}

#[test]
fn parallel_links_and_silent_peer() {
    use sund_sim::link::LinkConfig;
    let mut s = lab();
    for (a, b) in [(0, 0), (1, 1), (2, 1)] {
        s.net.disconnect(NodeId(a), b).unwrap();
    }
    for i in 0..2 {
        s.net
            .connect(
                (NodeId(0), i),
                (NodeId(1), i),
                LinkConfig::ethernet(100_000_000),
            )
            .unwrap();
    }
    run(&mut s, 60);
    assert!(
        s.tree_label(NodeId(0), 0)
            .unwrap()
            .contains("Root · Forwarding")
    );
    assert!(
        s.tree_label(NodeId(0), 1)
            .unwrap()
            .contains("Alternate · Blocking")
    );
    s.net.disconnect(NodeId(0), 0).unwrap();
    let mut cfg = LinkConfig::ethernet(1_000_000_000);
    cfg.reliability = 0.0;
    s.net.connect((NodeId(0), 0), (NodeId(1), 0), cfg).unwrap();
    run(&mut s, 60);
    assert!(
        s.tree_label(NodeId(0), 0)
            .unwrap()
            .contains("Disabled · Blocking")
    );
    assert!(
        s.tree_label(NodeId(0), 1)
            .unwrap()
            .contains("Root · Forwarding")
    );
}

fn protocol(mode: &str) -> Studio {
    let mut s = lab();
    for (i, name) in ["SW0", "SW1", "SW2"].iter().enumerate() {
        for line in [
            "enable",
            "conf t",
            &format!("spanning-tree mode {mode}"),
            "spanning-tree priority 32768",
        ] {
            cmd(&mut s, name, line);
        }
        if mode.ends_with("pvst") {
            for line in [
                "vlan 10",
                "exit",
                "vlan 20",
                "exit",
                "int fa0/1",
                "switchport mode trunk",
                "exit",
                "int fa0/2",
                "switchport mode trunk",
                "exit",
                "int fa0/3",
                "switchport access vlan 10",
                "exit",
            ] {
                cmd(&mut s, name, line);
            }
            if i == 0 {
                cmd(&mut s, name, "span vlan 10 pri 4096");
            }
            if i == 1 {
                cmd(&mut s, name, "span vlan 20 pri 4096");
            }
        } else if i == 0 {
            cmd(&mut s, name, "span pri 4096");
        }
        cmd(&mut s, name, "end");
    }
    s
}
#[test]
fn rapid_proposal_and_failover() {
    let mut s = protocol("rstp");
    run(&mut s, 6);
    assert!(state(&s, 0).contains("Alternate"));
    assert!(state(&s, 1).contains("Forwarding"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    s.net.disconnect(NodeId(2), 1).unwrap();
    run(&mut s, 6);
    assert!(
        state(&s, 0).contains("Root · Forwarding"),
        "{}",
        cmd(&mut s, "SW2", "show spanning-tree")
    );
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
}
#[test]
fn independent_vlan_elections() {
    for (mode, time) in [("pvst", 40), ("rapid-pvst", 7)] {
        let mut s = protocol(mode);
        run(&mut s, time);
        let bytes = s.doc.to_sbf().unwrap();
        let mut copy = Studio::open("campus.sbf", &bytes).unwrap().0;
        run(&mut copy, time);
        for lab in [&mut s, &mut copy] {
            for (vlan, root) in [(10, 0), (20, 1)] {
                let sw = lab.net.device_as::<Switch>(NodeId(root)).unwrap();
                let expected = sw.kernel.tree.instances[&vlan].id(sw.kernel.ports[0].mac);
                let mut forwarding = 0;
                for id in 0..3 {
                    let t = &lab
                        .net
                        .device_as::<Switch>(NodeId(id))
                        .unwrap()
                        .kernel
                        .tree
                        .instances[&vlan];
                    assert_eq!(t.root, Some(expected));
                    forwarding += t
                        .ports
                        .values()
                        .filter(|p| p.state == sund_devices::stp::State::Forwarding)
                        .count();
                }
                assert_eq!(forwarding, 5, "{mode} vlan {vlan}");
            }
            assert!(
                cmd(lab, "SW0", "show spanning-tree vlan 10").contains("This bridge is the root")
            );
            assert!(cmd(lab, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
        }
    }
}
#[test]
fn lacp_crossed_members() {
    let mut s = Studio::open("bundle.sund", include_bytes!("../../../labs/bundle.sund"))
        .unwrap()
        .0;
    for line in [
        "enable",
        "conf t",
        "int fa0/1",
        "channel-group 1 mode passive",
        "exit",
        "int fa0/2",
        "channel-group 1 mode passive",
        "end",
    ] {
        cmd(&mut s, "SW0", line);
    }
    run(&mut s, 12);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(100% loss)"));
    for line in [
        "conf t",
        "int fa0/1",
        "channel-group 1 mode active",
        "exit",
        "int fa0/2",
        "channel-group 1 mode active",
        "end",
    ] {
        cmd(&mut s, "SW0", line);
    }
    let mut s = Studio::open("bundle.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    run(&mut s, 12);
    for id in [0, 1] {
        let k = &s.net.device_as::<Switch>(NodeId(id)).unwrap().kernel;
        assert_eq!(k.channels.logical(0), Some(0));
        assert_eq!(k.channels.logical(1), Some(0));
        assert_eq!(k.flood_ports(1, 2).iter().filter(|&&p| p < 2).count(), 1);
    }
    assert_eq!(
        cmd(&mut s, "SW0", "show etherchannel summary")
            .matches("bundled")
            .count(),
        2
    );
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    s.net.disconnect(NodeId(0), 0).unwrap();
    run(&mut s, 12);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
}
#[test]
fn rapid_remote_administrative_failure_and_repair() {
    let mut s = protocol("rstp");
    run(&mut s, 8);
    for (action, root) in [("shut", 0), ("no shut", 1)] {
        for line in ["conf t", "int fa0/2", action, "end"] {
            cmd(&mut s, "SW0", line);
        }
        run(&mut s, 5);
        assert!(
            state(&s, root).contains("Root · Forwarding"),
            "{}",
            cmd(&mut s, "SW2", "show spanning-tree")
        );
        assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    }
}

#[test]
fn rapid_pvst_pruning_changes_only_one_tree() {
    let mut s = protocol("rapid-pvst");
    run(&mut s, 9);
    let root_port = |s: &Studio, v: u16| {
        s.net
            .device_as::<Switch>(NodeId(2))
            .unwrap()
            .kernel
            .tree
            .instances[&v]
            .ports
            .iter()
            .find_map(|(&i, p)| (p.role == sund_devices::stp::Role::Root).then_some(i))
    };
    assert_eq!(root_port(&s, 10), Some(1));
    assert_eq!(root_port(&s, 20), Some(0));
    for line in [
        "conf t",
        "int fa0/2",
        "switchport trunk allowed vlan 1,20",
        "end",
    ] {
        cmd(&mut s, "SW2", line);
    }
    run(&mut s, 10);
    assert_eq!(root_port(&s, 10), Some(0));
    assert_eq!(root_port(&s, 20), Some(0));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    for line in [
        "conf t",
        "int fa0/2",
        "switchport trunk allowed vlan 1,10,20",
        "end",
    ] {
        cmd(&mut s, "SW2", line);
    }
    run(&mut s, 10);
    assert_eq!(root_port(&s, 10), Some(1));
    assert_eq!(root_port(&s, 20), Some(0));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
}

#[test]
fn static_bundle_tracks_capacity_and_rejects_mixed_protocols() {
    let mut doc = Studio::open("bundle.sund", include_bytes!("../../../labs/bundle.sund"))
        .unwrap()
        .0
        .doc;
    for node in &mut doc.nodes[..2] {
        node.config.truncate(1);
        node.config.extend(
            [
                "int fa0/1",
                "channel-group 1 mode on",
                "exit",
                "int fa0/2",
                "channel-group 1 mode on",
                "exit",
            ]
            .map(String::from),
        );
    }
    let mut s = Studio::open("static.sbf", &doc.to_sbf().unwrap())
        .unwrap()
        .0;
    run(&mut s, 12);
    let cost = |s: &Studio| {
        (0..2)
            .map(|i| {
                s.net
                    .device_as::<Switch>(NodeId(i))
                    .unwrap()
                    .kernel
                    .tree
                    .cost
            })
            .max()
            .unwrap()
    };
    assert_eq!(cost(&s), 12);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    for line in ["enable", "conf t", "int fa0/2"] {
        cmd(&mut s, "SW0", line);
    }
    let out = s
        .terminal("SW0", "channel-group 1 mode active", false)
        .unwrap()
        .output;
    assert!(out.last().unwrap().contains("Cannot mix"));
    cmd(&mut s, "SW0", "end");
    assert_eq!(
        cmd(&mut s, "SW0", "show etherchannel summary")
            .matches("Static")
            .count(),
        2
    );
    s.net.disconnect(NodeId(0), 0).unwrap();
    run(&mut s, 12);
    assert_eq!(cost(&s), 19);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
}

#[test]
fn port_channel_trunk_pruning_shutdown_and_replay() {
    let mut s = Studio::open("bundle.sund", include_bytes!("../../../labs/bundle.sund"))
        .unwrap()
        .0;
    for (node, group) in [("SW0", "interface port-channel 1"), ("SW1", "int Po2")] {
        for line in [
            "enable",
            "conf t",
            "int fa0/3",
            "switchport access vlan 10",
            "exit",
        ] {
            cmd(&mut s, node, line);
        }
        if node == "SW0" {
            for line in [
                "int fa0/1",
                "channel-group 1 mode active",
                "exit",
                "int fa0/2",
                "channel-group 1 mode active",
                "exit",
            ] {
                cmd(&mut s, node, line);
            }
        }
        for line in [
            group,
            "switchport mode trunk",
            "switchport trunk native vlan 20",
            "switchport trunk allowed vlan 10,20",
            "spanning-tree cost 7",
            "end",
        ] {
            cmd(&mut s, node, line);
        }
    }
    run(&mut s, 12);
    assert!(
        cmd(&mut s, "SW0", "show interfaces Po1").contains("2/2 bundled, trunk, native VLAN 20")
    );
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    for line in [
        "conf t",
        "int Po1",
        "switchport trunk allowed vlan remove 10",
        "end",
    ] {
        cmd(&mut s, "SW0", line);
    }
    run(&mut s, 5);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(100% loss)"));
    for line in [
        "conf t",
        "interface Port-channel1",
        "switchport trunk allowed vlan add 10",
        "shutdown",
        "end",
    ] {
        cmd(&mut s, "SW0", line);
    }
    let mut s = Studio::open("trunk.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    run(&mut s, 12);
    assert!(cmd(&mut s, "SW0", "show interfaces Po1").contains("administratively down"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(100% loss)"));
    for line in ["enable", "conf t", "int Po1", "no shut", "end"] {
        cmd(&mut s, "SW0", line);
    }
    run(&mut s, 12);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    for id in 0..2 {
        let k = &s.net.device_as::<Switch>(NodeId(id)).unwrap().kernel;
        assert_eq!(k.ports[0].mode, k.ports[1].mode);
        assert_eq!(k.ports[1].path_cost, Some(7));
    }
}

fn negotiated_pair(left: &str, right: &str) -> Studio {
    let mut doc = Studio::open("bundle.sund", include_bytes!("../../../labs/bundle.sund"))
        .unwrap()
        .0
        .doc;
    for (i, mode) in [left, right].iter().enumerate() {
        let cfg = &mut doc.nodes[i].config;
        cfg.truncate(1);
        for port in [1, 2] {
            cfg.extend([
                format!("interface fa0/{port}"),
                format!("channel-group {} mode {mode}", i + 1),
                "exit".into(),
            ]);
        }
    }
    Studio::open("negotiation.sbf", &doc.to_sbf().unwrap())
        .unwrap()
        .0
}

#[test]
fn pagp_negotiation_matrix_and_one_sided_timeout() {
    for (a, b, expected) in [
        ("auto", "auto", 0),
        ("active", "desirable", 0),
        ("desirable", "passive", 0),
        ("desirable", "desirable", 2),
        ("desirable", "auto", 2),
        ("auto", "desirable", 2),
    ] {
        let mut s = negotiated_pair(a, b);
        run(&mut s, 12);
        for id in 0..2 {
            let k = &s.net.device_as::<Switch>(NodeId(id)).unwrap().kernel;
            assert_eq!(k.channels.count(0), expected, "{a} {b} {id}");
        }
        let ping = cmd(&mut s, "PC0", "ping 192.0.2.2");
        assert!(
            ping.ends_with(if expected == 2 {
                "(0% loss)"
            } else {
                "(100% loss)"
            }),
            "{a} {b} {ping}"
        );
    }
    let mut s = negotiated_pair("desirable", "auto");
    run(&mut s, 12);
    assert!(
        cmd(&mut s, "SW0", "show etherchannel summary")
            .contains("PAgP FastEthernet0/1 desirable bundled")
    );
    for line in ["enable", "conf t", "int Po1", "shutdown", "end"] {
        cmd(&mut s, "SW0", line);
    }
    run(&mut s, 4);
    assert!(cmd(&mut s, "SW1", "show interfaces Po2").contains("0/2 bundled"));
    for line in ["conf t", "int Po1", "no shutdown", "end"] {
        cmd(&mut s, "SW0", line);
    }
    run(&mut s, 12);
    assert!(cmd(&mut s, "SW1", "show interfaces Po2").contains("2/2 bundled"));
    s.net.disconnect(NodeId(0), 0).unwrap();
    run(&mut s, 12);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
}

#[test]
fn channel_grade_requires_operational_members_in_the_requested_mode() {
    for (a, b, score) in [
        ("desirable", "auto", 4),
        ("active", "passive", 10),
        ("passive", "passive", 0),
    ] {
        let mut s = negotiated_pair(a, b);
        assert!(s.grade().unwrap().contains(&format!("Score {score}/10")));
        if score == 10 {
            s.net.disconnect(NodeId(0), 0).unwrap();
            let result = s.grade().unwrap();
            assert!(result.contains("Score 4/10"), "{result}");
        }
    }
}

#[test]
fn show_channel_neighbor_and_bridge_tables_follow_member_loss() {
    for (mode, peer, show) in [
        ("active", "passive", "show lacp neighbor"),
        ("desirable", "auto", "show pagp neighbor"),
    ] {
        let mut s = negotiated_pair(mode, peer);
        run(&mut s, 12);
        cmd(&mut s, "SW0", "enable");
        let neighbors = cmd(&mut s, "SW0", show);
        assert!(
            neighbors
                .lines()
                .any(|l| l.starts_with("FastEthernet0/1 Po1")
                    && l.contains(" 2 2 ")
                    && l.ends_with("consistent")),
            "{neighbors}"
        );
        for line in ["conf t", "int Po1", "switchport mode trunk", "end"] {
            cmd(&mut s, "SW0", line);
        }
        for line in [
            "enable",
            "conf t",
            "int Po2",
            "switchport mode trunk",
            "end",
        ] {
            cmd(&mut s, "SW1", line);
        }
        for n in [2, 1] {
            run(&mut s, 12);
            assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
            for show in [
                "show spanning-tree",
                "show interfaces trunk",
                "show mac address-table",
            ] {
                let out = cmd(&mut s, "SW0", show);
                let rows = out.rsplit_once(show).unwrap().1;
                assert!(
                    rows.contains("Po1") && !rows.contains("FastEthernet0/1 "),
                    "{rows}"
                );
            }
            let out = cmd(&mut s, "SW0", show);
            assert_eq!(
                out.rsplit_once(show)
                    .unwrap()
                    .1
                    .matches("consistent")
                    .count(),
                n
            );
            if n == 2 {
                s.net.disconnect(NodeId(0), 0).unwrap();
            }
        }
    }
}

#[test]
fn minimum_links_suspends_data_but_keeps_lacp_alive() {
    let mut s = negotiated_pair("active", "passive");
    for line in [
        "enable",
        "conf t",
        "int Po1",
        "port-channel min-links 2",
        "end",
    ] {
        cmd(&mut s, "SW0", line);
    }
    let mut s = Studio::open("minimum.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    run(&mut s, 12);
    assert!(cmd(&mut s, "SW0", "show interfaces Po1").contains("minimum links 2"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    for line in ["enable", "conf t", "int fa0/2", "shutdown", "end"] {
        cmd(&mut s, "SW0", line);
    }
    run(&mut s, 10);
    assert!(cmd(&mut s, "SW0", "show interfaces Po1").contains("Port-channel1 is down"));
    assert!(cmd(&mut s, "SW0", "show lacp neighbor").contains("consistent"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(100% loss)"));
    for line in ["conf t", "int fa0/2", "no shut", "end"] {
        cmd(&mut s, "SW0", line);
    }
    run(&mut s, 12);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
    for line in ["conf t", "int Po1", "no port-channel min-links", "end"] {
        cmd(&mut s, "SW0", line);
    }
    s.net.disconnect(NodeId(0), 1).unwrap();
    run(&mut s, 12);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
}

#[test]
fn invalid_member_edits_are_atomic_and_channel_survives_startup_reload() {
    let mut s = negotiated_pair("active", "passive");
    for line in [
        "enable",
        "conf t",
        "int Po1",
        "port-channel min-links 2",
        "switchport mode trunk",
        "switchport trunk allowed vlan 1,10",
    ] {
        cmd(&mut s, "SW0", line);
    }
    let out = s
        .terminal("SW0", "switchport trunk allowed vlan add 20,4095", false)
        .unwrap()
        .output;
    assert!(out.last().unwrap().starts_with('%'));
    for line in ["exit", "int fa0/1"] {
        cmd(&mut s, "SW0", line);
    }
    let out = s
        .terminal("SW0", "switchport access vlan 20", false)
        .unwrap()
        .output;
    assert!(out.last().unwrap().contains("Configure Port-channel1"));
    for line in ["exit", "int fa0/4"] {
        cmd(&mut s, "SW0", line);
    }
    let out = s
        .terminal("SW0", "channel-group 1 mode active", false)
        .unwrap()
        .output;
    assert!(out.last().unwrap().contains("Incompatible member"));
    for line in ["end", "copy run start", "reload", "enable"] {
        cmd(&mut s, "SW0", line);
    }
    run(&mut s, 15);
    let out = cmd(&mut s, "SW0", "show interfaces Po1");
    let detail = out.rsplit_once("show interfaces Po1").unwrap().1;
    assert!(
        detail.contains("2/2 bundled")
            && detail.contains("2 allowed VLANs")
            && detail.contains("minimum links 2"),
        "{detail}"
    );
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").ends_with("(0% loss)"));
}

fn config(s: &mut Studio, sw: &str, lines: &[&str]) {
    cmd(s, sw, "conf t");
    for line in lines {
        cmd(s, sw, line);
    }
    cmd(s, sw, "end");
}
#[test]
fn guard_lab_blocks_superior_and_recovers_after_priority_change() {
    let mut s = Studio::guards().unwrap();
    assert!(s.grade().unwrap().contains("Score 4/10"));
    for sw in ["SW0", "SW1"] {
        cmd(&mut s, sw, "enable");
    }
    config(&mut s, "SW0", &["int fa0/1", "spanning-tree guard root"]);
    config(&mut s, "SW1", &["int fa0/3", "spanning-tree portfast"]);
    run(&mut s, 60);
    assert!(cmd(&mut s, "SW0", "sh span inconsistentports").contains("root-inconsistent"));
    assert!(
        s.tree_label(NodeId(0), 0)
            .unwrap()
            .contains("root-inconsistent")
    );
    for bytes in [s.doc.to_sbf().unwrap(), s.doc.to_json().into_bytes()] {
        let mut reopened = Studio::open("guards.sund", &bytes).unwrap().0;
        let grade = reopened.grade().unwrap();
        assert!(grade.contains("Score 10/10"), "{grade}");
    }
    config(&mut s, "SW0", &["span pri 4096"]);
    run(&mut s, 40);
    assert!(s.tree_label(NodeId(0), 0).unwrap().contains("Forwarding"));
}
#[test]
fn bpdu_guard_manual_and_virtual_time_recovery() {
    let mut s = lab();
    cmd(&mut s, "SW0", "enable");
    config(
        &mut s,
        "SW0",
        &["int fa0/1", "span portfast", "span bpduguard enable"],
    );
    run(&mut s, 4);
    assert!(s.tree_label(NodeId(0), 0).unwrap().contains("err-disabled"));
    assert!(cmd(&mut s, "SW0", "show interfaces status err-disabled").contains("bpduguard"));
    config(
        &mut s,
        "SW0",
        &["int fa0/1", "no span bpduguard enable", "shut", "no shut"],
    );
    run(&mut s, 40);
    assert!(s.tree_label(NodeId(0), 0).unwrap().contains("Forwarding"));
    config(
        &mut s,
        "SW0",
        &[
            "errdisable recovery cause bpduguard",
            "errdisable recovery interval 30",
            "int fa0/1",
            "span bpduguard enable",
        ],
    );
    run(&mut s, 4);
    assert!(s.tree_label(NodeId(0), 0).unwrap().contains("err-disabled"));
    config(&mut s, "SW0", &["int fa0/1", "no span bpduguard enable"]);
    run(&mut s, 20);
    assert!(s.tree_label(NodeId(0), 0).unwrap().contains("err-disabled"));
    run(&mut s, 12);
    assert!(!s.tree_label(NodeId(0), 0).unwrap().contains("err-disabled"));
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("BPDU Guard recovered"))
    );
}
#[test]
fn loop_guard_holds_silent_root_until_real_bpdu_returns() {
    let mut s = protocol("rstp");
    config(&mut s, "SW2", &["int fa0/2", "span guard loop"]);
    run(&mut s, 12);
    assert!(state(&s, 1).contains("Root"));
    config(&mut s, "SW0", &["int fa0/2", "span bpdufilter enable"]);
    run(&mut s, 9);
    assert!(
        state(&s, 1).contains("loop-inconsistent"),
        "{}",
        state(&s, 1)
    );
    assert!(state(&s, 0).contains("Root"));
    assert!(s.tree_label(NodeId(0), 1).unwrap().contains("Filter"));
    config(&mut s, "SW0", &["int fa0/2", "no span bpdufilter"]);
    run(&mut s, 12);
    assert!(
        state(&s, 1).contains("Root · Forwarding"),
        "{}",
        state(&s, 1)
    );
}
#[test]
fn mixed_common_and_per_vlan_triangle_converges() {
    for left in ["stp", "rstp"] {
        for right in ["pvst", "rapid-pvst"] {
            let mut s = protocol(right);
            config(
                &mut s,
                "SW0",
                &[&format!("span mode {left}"), "span pri 4096"],
            );
            run(&mut s, 65);
            let roots: Vec<_> = (0..3)
                .map(|i| {
                    s.net
                        .device_as::<Switch>(NodeId(i))
                        .unwrap()
                        .kernel
                        .tree
                        .root
                        .unwrap()
                })
                .collect();
            assert!(
                roots.iter().all(|r| *r == roots[0]),
                "{left} {right} {roots:?}"
            );
            assert!(s.tree_label(NodeId(1), 0).unwrap().contains("boundary"));
            assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
        }
    }
}

#[test]
fn native_mismatch_is_held_and_clears_after_repair() {
    let mut s = protocol("rapid-pvst");
    run(&mut s, 15);
    config(
        &mut s,
        "SW2",
        &["int fa0/2", "switchport trunk native vlan 10"],
    );
    run(&mut s, 6);
    assert!(
        state(&s, 1).contains("PVID-inconsistent"),
        "{}",
        state(&s, 1)
    );
    config(
        &mut s,
        "SW2",
        &["int fa0/2", "switchport trunk native vlan 1"],
    );
    run(&mut s, 20);
    assert!(!state(&s, 1).contains("inconsistent"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
}

#[test]
fn rapid_vlan_change_preserves_other_learned_addresses() {
    let mut s = protocol("rapid-pvst");
    run(&mut s, 30);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
    let learned = |s: &Studio| {
        s.net
            .device_as::<Switch>(NodeId(1))
            .unwrap()
            .kernel
            .mac_table_sorted()
            .into_iter()
            .filter(|((v, _), _)| *v == 10)
            .collect::<Vec<_>>()
    };
    let before = learned(&s);
    assert!(!before.is_empty());
    config(&mut s, "SW2", &["spanning-tree vlan 20 priority 0"]);
    run(&mut s, 20);
    assert_eq!(learned(&s), before);
    config(&mut s, "SW2", &["spanning-tree vlan 10 priority 0"]);
    run(&mut s, 20);
    assert!(learned(&s).is_empty());
}

#[test]
fn portfast_withdrawal_and_classic_tcn_acknowledgement() {
    let mut s = lab();
    cmd(&mut s, "SW0", "enable");
    config(&mut s, "SW0", &["int fa0/1", "span portfast"]);
    run(&mut s, 0);
    assert!(s.tree_label(NodeId(0), 0).unwrap().contains("PortFast"));
    run(&mut s, 2);
    assert!(!s.tree_label(NodeId(0), 0).unwrap().contains("PortFast"));
    run(&mut s, 40);
    assert!(s.net.log().entries().any(|e| e.text.contains("TCA 1")));
}
fn mst_lab() -> Studio {
    let mut s = protocol("rapid-pvst");
    for name in ["SW0", "SW1", "SW2"] {
        config(
            &mut s,
            name,
            &[
                "spanning-tree mode mst",
                "spanning-tree mst configuration",
                "name Ocean",
                "revision 7",
                "instance 1 vlan 10-12",
                "instance 2 vlan 20,30",
                "exit",
            ],
        );
    }
    config(&mut s, "SW0", &["spanning-tree mst 1 priority 4096"]);
    config(&mut s, "SW1", &["spanning-tree mst 2 priority 4096"]);
    s
}
#[test]
fn mst_instances_elect_distinct_roots_and_replay() {
    let mut s = mst_lab();
    run(&mut s, 16);
    let output = cmd(&mut s, "SW2", "show spanning-tree mst configuration");
    assert!(
        output.contains("Ocean") && output.contains("instance 1 vlan 10-12"),
        "{output}"
    );
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("MSTP BPDU") && e.text.contains("instances 2"))
    );
    let bytes = s.doc.to_sbf().unwrap();
    let mut copy = Studio::open("mst.sbf", &bytes).unwrap().0;
    run(&mut copy, 16);
    for lab in [&mut s, &mut copy] {
        for i in 0..3 {
            let tree = &lab.net.device_as::<Switch>(NodeId(i)).unwrap().kernel.tree;
            assert_eq!(tree.mapping(11), 1);
            assert_eq!(tree.mapping(20), 2);
            for (v, root) in [(10, 0), (20, 1)] {
                let expected = &lab.net.device_as::<Switch>(NodeId(root)).unwrap().kernel;
                assert_eq!(
                    tree.instance(v).unwrap().root,
                    Some(expected.tree.instance(v).unwrap().id(expected.ports[0].mac))
                );
            }
        }
        assert!(
            state(lab, 0).contains("MST1 Alternate"),
            "{}",
            state(lab, 0)
        );
        assert!(
            state(lab, 1).contains("MST2 Alternate"),
            "{}",
            state(lab, 1)
        );
        assert!(cmd(lab, "PC0", "ping 192.0.2.2").contains("Received = 4"));
    }
    config(&mut s, "SW0", &["int fa0/2", "shutdown"]);
    run(&mut s, 15);
    assert!(
        state(&s, 0).contains("MST1 Root · Forwarding"),
        "{}",
        state(&s, 0)
    );
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
}
#[test]
fn mst_revision_boundary_and_atomic_reconfiguration() {
    let mut s = mst_lab();
    run(&mut s, 15);
    config(&mut s, "SW2", &["span mst configuration", "revision 8"]);
    run(&mut s, 16);
    assert!(state(&s, 0).contains("boundary"), "{}", state(&s, 0));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
    config(&mut s, "SW2", &["span mst configuration", "revision 7"]);
    run(&mut s, 16);
    assert!(!state(&s, 0).contains("boundary"));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
    cmd(&mut s, "SW2", "conf t");
    cmd(&mut s, "SW2", "span mst configuration");
    let old = cmd(&mut s, "SW2", "show");
    for line in [
        "revision 65536",
        "instance 1 vlan 10-4095",
        "instance 0 vlan 10",
        "name aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ] {
        assert!(
            s.terminal("SW2", line, false)
                .unwrap()
                .output
                .last()
                .unwrap()
                .contains('%'),
            "{line}"
        );
    }
    assert!(cmd(&mut s, "SW2", "show").ends_with(old.lines().last().unwrap()));
}

#[test]
fn mst_graded_lab_requires_active_roots() {
    let mut s = Studio::mst_lab().unwrap();
    assert!(s.grade().unwrap().contains("Score 4/10"));
    for i in [1, 2] {
        let name = format!("SW{i}");
        cmd(&mut s, &name, "enable");
        config(&mut s, &name, &[&format!("span mst {i} priority 4096")]);
    }
    let grade = s.grade().unwrap();
    assert!(grade.contains("Score 10/10"), "{grade}");
    let mut reopened = Studio::open("mst.sbf", &s.doc.to_sbf().unwrap()).unwrap().0;
    assert!(reopened.grade().unwrap().contains("Score 10/10"));
}
#[test]
fn mst_boundary_connects_legacy_and_per_vlan_neighbors() {
    for mode in ["rstp", "stp", "pvst", "rapid-pvst"] {
        let mut s = mst_lab();
        config(&mut s, "SW2", &[&format!("span mode {mode}")]);
        run(&mut s, 60);
        assert!(
            s.tree_label(NodeId(0), 1).unwrap().contains("boundary"),
            "{mode}"
        );
        assert!(
            cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"),
            "{mode}"
        );
    }
}

#[test]
fn classic_tcn_retries_until_root_acknowledges() {
    let mut s = lab();
    solve(&mut s);
    run(&mut s, 25);
    // Suppress the root's replies across the learning-to-forwarding transition,
    // for less than max age so the downstream root port stays elected.
    config(&mut s, "SW0", &["int fa0/1", "span bpdufilter enable"]);
    let sent = |s: &Studio| {
        s.net
            .log()
            .entries()
            .filter(|e| {
                e.node == Some(NodeId(1))
                    && e.port == Some(0)
                    && matches!(e.kind, sund_sim::LogKind::FrameTx)
                    && e.text.contains("STP topology change notification")
            })
            .count()
    };
    let initial = sent(&s);
    run(&mut s, 12);
    assert!(sent(&s) >= initial + 2);
    config(&mut s, "SW0", &["int fa0/1", "no span bpdufilter"]);
    run(&mut s, 10);
    assert!(s.net.log().entries().any(|e| e.node == Some(NodeId(1))
        && e.port == Some(0)
        && matches!(e.kind, sund_sim::LogKind::FrameRx)
        && e.text.contains("TCA 1")));
    let recovered = sent(&s);
    run(&mut s, 14);
    assert_eq!(sent(&s), recovered);
}

#[test]
fn three_regions_compare_external_cost_and_recover() {
    let mut s = mst_lab();
    config(&mut s, "SW0", &["span mst 0 priority 4096"]);
    for (name, region) in [("SW1", "North"), ("SW2", "South")] {
        config(
            &mut s,
            name,
            &["span mst configuration", &format!("name {region}"), "exit"],
        );
    }
    config(&mut s, "SW1", &["int fa0/1", "span cost 11"]);
    config(
        &mut s,
        "SW2",
        &[
            "int fa0/1",
            "span cost 13",
            "exit",
            "int fa0/2",
            "span cost 31",
        ],
    );
    for (cost, port) in [(24, 0), (7, 1), (24, 0)] {
        config(
            &mut s,
            "SW2",
            &[
                "int fa0/2",
                &format!("span cost {}", if port == 1 { 7 } else { 31 }),
            ],
        );
        run(&mut s, 30);
        let tree = &s.net.device_as::<Switch>(NodeId(2)).unwrap().kernel.tree;
        assert_eq!(tree.cost, cost);
        assert!(state(&s, port).contains("Root"), "{}", state(&s, port));
        assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
    }
}

#[test]
fn redundant_mst_regions_reconverge_after_internal_and_external_failures() {
    let mut d = mst_lab().doc;
    let old = d.links[..3].to_vec();
    for i in 0..3 {
        let mut sw = d.nodes[i].clone();
        sw.name = format!("East{i}");
        sw.config.extend([
            "spanning-tree mst configuration".into(),
            "name East".into(),
            "exit".into(),
        ]);
        d.nodes.push(sw);
    }
    for mut l in old {
        for e in [&mut l.a, &mut l.b] {
            e.node = e.node.replace("SW", "East");
        }
        d.links.push(l);
    }
    d.links[4].b.node = "East2".into();
    for i in 0..2 {
        let mut l = d.links[0].clone();
        l.a = sund_topology::Endpoint::new(&format!("SW{i}"), "Fa0/4");
        l.b = sund_topology::Endpoint::new(&format!("East{i}"), "Fa0/4");
        d.links.push(l);
        for j in [i, 5 + i] {
            d.nodes[j].config.extend([
                "interface Fa0/4".into(),
                "switchport mode trunk".into(),
                "exit".into(),
            ]);
        }
    }
    let mut s = Studio::open("regions.sbf", &d.to_sbf().unwrap()).unwrap().0;
    for failure in [None, Some((5, 0)), Some((0, 3)), Some((2, 1))] {
        if let Some((n, i)) = failure {
            s.net.disconnect(NodeId(n), i).unwrap();
        }
        run(&mut s, 55);
        let tree = |n| &s.net.device_as::<Switch>(NodeId(n)).unwrap().kernel.tree;
        for i in [0, 1, 2, 5, 6, 7] {
            assert_eq!(tree(i).root, tree(0).root, "{failure:?} node {i}");
            for vlan in [10, 20] {
                let local = if i < 5 { 0 } else { 5 };
                assert_eq!(
                    tree(i).instance(vlan).unwrap().root,
                    tree(local).instance(vlan).unwrap().root
                );
                assert_ne!(
                    tree(0).instance(vlan).unwrap().root,
                    tree(5).instance(vlan).unwrap().root
                );
            }
        }
        let out = cmd(&mut s, "PC0", "ping 192.0.2.2");
        assert!(
            out.lines()
                .rev()
                .take(5)
                .any(|l| l.contains("Received = 4")),
            "{failure:?} {out}"
        );
    }
}
