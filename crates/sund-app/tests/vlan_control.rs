use std::time::Duration;
use sund_app::Studio;
use sund_core::NodeId;
use sund_devices::{PortMode, Switch};
use sund_packet::{EtherType, Frame, MacAddr, VlanTag};
fn cmd(s: &mut Studio, sw: &str, line: &str) -> String {
    let out = s.terminal(sw, line, false).unwrap().output.pop().unwrap();
    assert!(
        !out.contains('%') || out.contains("0% loss"),
        "{sw} {line}: {out}"
    );
    out
}
fn config(s: &mut Studio, sw: &str, lines: &[&str]) {
    cmd(s, sw, "conf t");
    for line in lines {
        cmd(s, sw, line);
    }
    cmd(s, sw, "end");
}
fn lab() -> Studio {
    let mut d = Studio::triangle().unwrap().doc;
    d.links.retain(|l| l.a.node != "SW0" && l.b.node != "SW0");
    let mut s = Studio::new(d).unwrap();
    for name in ["SW1", "SW2"] {
        cmd(&mut s, name, "enable");
        config(&mut s, name, &["span mode rstp"]);
    }
    s
}
fn run(s: &mut Studio, n: u64) {
    assert!(s.net.run_bounded(Duration::from_secs(n), 5000));
}
fn sw(s: &Studio, n: u32) -> &sund_devices::SwitchKernel {
    &s.net.device_as::<Switch>(NodeId(n)).unwrap().kernel
}
fn trunk(s: &Studio, n: u32) -> bool {
    matches!(sw(s, n).ports[2 - n as usize].mode, PortMode::Trunk { .. })
}
#[test]
fn dtp_pair_matrix_silence_and_restart() {
    for (a, b, ok) in [
        ("auto", "auto", false),
        ("auto", "desirable", true),
        ("desirable", "auto", true),
        ("desirable", "desirable", true),
    ] {
        let mut s = lab();
        config(
            &mut s,
            "SW1",
            &["int fa0/2", &format!("switchport mode dynamic {a}")],
        );
        config(
            &mut s,
            "SW2",
            &["int fa0/1", &format!("switchport mode dynamic {b}")],
        );
        run(&mut s, 10);
        assert_eq!((trunk(&s, 1), trunk(&s, 2)), (ok, ok));
        assert!(s.net.log().entries().any(|e| e.text.contains("DTP ")));
        if ok {
            let mut restored = Studio::open("dtp.sbf", &s.doc.to_sbf().unwrap()).unwrap().0;
            assert!(!trunk(&restored, 1));
            run(&mut restored, 12);
            assert!(trunk(&restored, 1));
            config(
                &mut s,
                "SW2",
                &[
                    "int fa0/1",
                    "switchport mode trunk",
                    "switchport nonegotiate",
                ],
            );
            run(&mut s, 92);
            assert!(!trunk(&s, 1));
            config(&mut s, "SW2", &["int fa0/1", "no switchport nonegotiate"]);
            run(&mut s, 33);
            assert!(trunk(&s, 1));
        }
    }
}
#[test]
fn vtp_domain_revision_deletion_and_trunk_forwarding() {
    let mut s = lab();
    config(
        &mut s,
        "SW1",
        &[
            "vtp domain Sea",
            "vtp mode server",
            "vlan 25",
            "name Blue",
            "exit",
            "int fa0/2",
            "switchport mode trunk",
            "exit",
            "int fa0/3",
            "switchport access vlan 25",
        ],
    );
    config(
        &mut s,
        "SW2",
        &[
            "vtp domain Other",
            "vtp mode client",
            "int fa0/1",
            "switchport mode trunk",
        ],
    );
    run(&mut s, 40);
    assert!(!sw(&s, 2).vlans.contains_key(&25));
    config(&mut s, "SW2", &["vtp domain Sea"]);
    run(&mut s, 35);
    assert_eq!(sw(&s, 2).vlans.get(&25).unwrap(), "Blue");
    assert_eq!(sw(&s, 1).vtp.revision, sw(&s, 2).vtp.revision);
    assert!(cmd(&mut s, "SW2", "show vtp status").contains("accepted 1"));
    config(&mut s, "SW2", &["int fa0/3", "switchport access vlan 25"]);
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 4"));
    cmd(&mut s, "SW2", "conf t");
    assert!(
        s.terminal("SW2", "vlan 31", false)
            .unwrap()
            .output
            .last()
            .unwrap()
            .contains("read-only")
    );
    cmd(&mut s, "SW2", "end");
    let table = &mut s
        .net
        .device_as_mut::<Switch>(NodeId(2))
        .unwrap()
        .kernel
        .snooping
        .bindings;
    for (v, i) in [(25, 2), (1, 0)] {
        table.insert(
            (v, [2; 6]),
            ("192.0.2.2".parse().unwrap(), i, Duration::from_secs(500)),
        );
    }
    config(&mut s, "SW1", &["no vlan 25"]);
    run(&mut s, 4);
    let table = &sw(&s, 2).snooping.bindings;
    assert!(!table.contains_key(&(25, [2; 6])));
    assert!(table.contains_key(&(1, [2; 6])));
    assert!(!sw(&s, 2).vlans.contains_key(&25));
    assert!(cmd(&mut s, "PC0", "ping 192.0.2.2").contains("Received = 0"));
}
fn tagged(s: &mut Studio, tags: &[u16]) {
    let mut f = Frame::new(
        MacAddr([255; 6]),
        MacAddr([2, 7, 7, 7, 7, 7]),
        EtherType::Other(0x9000),
        vec![0; 64],
    );
    for &v in tags {
        f.vlans.push(VlanTag::new(v));
    }
    s.net.transmit_as(NodeId(3), 0, f);
    run(s, 1);
}
#[test]
fn voice_and_service_tags_are_isolated() {
    let mut s = lab();
    for (name, uplink) in [("SW1", "int fa0/2"), ("SW2", "int fa0/1")] {
        config(
            &mut s,
            name,
            &[
                uplink,
                "switchport mode trunk",
                "exit",
                "int fa0/3",
                "switchport voice vlan 50",
            ],
        );
    }
    run(&mut s, 12);
    let learned = |s: &Studio, v| {
        sw(s, 2)
            .mac_table
            .contains_key(&(v, MacAddr([2, 7, 7, 7, 7, 7])))
    };
    tagged(&mut s, &[51]);
    assert!(!learned(&s, 51));
    tagged(&mut s, &[50]);
    assert!(learned(&s, 50));
    tagged(&mut s, &[]);
    assert!(learned(&s, 1));
    for (name, uplink) in [("SW1", "int fa0/2"), ("SW2", "int fa0/1")] {
        config(
            &mut s,
            name,
            &[
                uplink,
                "switchport trunk qinq",
                "exit",
                "int fa0/3",
                "no switchport voice vlan",
                "switchport access vlan 200",
                "switchport mode dot1q-tunnel",
            ],
        );
    }
    let mut s = Studio::open("provider.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    run(&mut s, 15);
    tagged(&mut s, &[37]);
    assert!(learned(&s, 200) && !learned(&s, 37));
    assert!(s.net.log().entries().any(|e| e.node == Some(NodeId(4))
        && matches!(e.kind, sund_sim::LogKind::FrameRx)
        && e.text.contains(", vlan 37,")));
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("QinQ S-VLAN 200 C-VLAN 37"))
    );
}
#[test]
fn negotiated_trunk_grade_and_replay() {
    let mut s = Studio::open("trunk.sund", include_bytes!("../../../labs/trunk.sund"))
        .unwrap()
        .0;
    let grade = s.grade().unwrap();
    assert!(grade.contains("Score 0/10"), "{grade}");
    cmd(&mut s, "SW2", "enable");
    config(
        &mut s,
        "SW2",
        &["int fa0/1", "switchport mode dynamic desirable"],
    );
    run(&mut s, 60);
    config(&mut s, "SW2", &["int fa0/3", "switchport access vlan 25"]);
    for b in [s.doc.to_sbf().unwrap(), s.doc.to_json().into_bytes()] {
        let mut reopened = Studio::open("trunk.sund", &b).unwrap().0;
        let report = reopened.grade().unwrap();
        assert!(report.contains("Score 10/10"), "{report}");
    }
}

#[test]
fn flow_hash_policy_survives_reopen() {
    let mut s = lab();
    for b in sund_devices::lacp::Balance::ALL {
        config(
            &mut s,
            "SW1",
            &[&format!("port-channel load-balance {}", b.name())],
        );
        assert!(cmd(&mut s, "SW1", "show etherchannel load-balance").contains(b.name()));
        let other = Studio::open("hash.sbf", &s.doc.to_sbf().unwrap())
            .unwrap()
            .0;
        assert_eq!(sw(&other, 1).channels.balance, b);
    }
    config(&mut s, "SW1", &["no port-channel load-balance"]);
    assert_eq!(sw(&s, 1).channels.balance, sund_devices::lacp::Balance::Mac);
}

#[test]
fn vtp_transparent_hop_relays_without_installing() {
    let mut d = Studio::triangle().unwrap().doc;
    d.links.retain(|l| l.a.node != "SW2" || l.b.node != "SW0");
    let mut s = Studio::new(d).unwrap();
    for (name, role) in [("SW0", "server"), ("SW1", "transparent"), ("SW2", "client")] {
        cmd(&mut s, name, "enable");
        config(
            &mut s,
            name,
            &[
                "span mode rstp",
                "vtp domain Lab",
                &format!("vtp mode {role}"),
                "int fa0/1",
                "switchport mode trunk",
                "exit",
                "int fa0/2",
                "switchport mode trunk",
            ],
        );
    }
    config(&mut s, "SW0", &["vlan 89", "name Science"]);
    run(&mut s, 40);
    assert!(!sw(&s, 1).vlans.contains_key(&89));
    assert_eq!(sw(&s, 2).vlans[&89], "Science");
    config(&mut s, "SW1", &["int fa0/2", "shutdown"]);
    config(&mut s, "SW0", &["no vlan 89"]);
    run(&mut s, 40);
    assert!(sw(&s, 2).vlans.contains_key(&89));
    config(&mut s, "SW1", &["int fa0/2", "no shutdown"]);
    run(&mut s, 70);
    assert!(!sw(&s, 2).vlans.contains_key(&89));
}

#[test]
fn vtp_rejects_incomplete_out_of_order_and_expired_updates() {
    let mut s = lab();
    config(&mut s, "SW1", &["int fa0/2", "switchport mode trunk"]);
    config(
        &mut s,
        "SW2",
        &[
            "vtp domain Lab",
            "vtp mode client",
            "int fa0/1",
            "switchport mode trunk",
        ],
    );
    run(&mut s, 20);
    let db = (1..=200).map(|n| (n, format!("Test{n}"))).collect();
    let frames = sund_packet::vlan::advertisements(MacAddr([2, 1, 2, 3, 4, 5]), "Lab", 17, &db);
    assert!(frames.len() > 3);
    let send = |s: &mut Studio, frames: &[Frame]| {
        for f in frames {
            s.net.transmit_as(NodeId(1), 1, f.clone());
        }
        run(s, 1);
    };
    send(&mut s, &frames[..2]);
    assert_eq!(sw(&s, 2).vtp.revision, 0);
    run(&mut s, 11);
    send(&mut s, &frames[2..]);
    assert_eq!(sw(&s, 2).vtp.revision, 0);
    send(&mut s, &frames[..1]);
    send(&mut s, &frames[2..]);
    assert!(!sw(&s, 2).vlans.contains_key(&200));
    send(&mut s, &frames);
    assert_eq!(sw(&s, 2).vtp.revision, 17);
    assert_eq!(sw(&s, 2).vlans[&200], "Test200");
    send(&mut s, &frames);
    assert_eq!(sw(&s, 2).vtp.accepted, 1);
}

#[test]
fn voice_and_tunnel_objectives_require_matching_live_ports_after_replay() {
    use sund_activity::{Activity, Objective, Task};
    let mut s = lab();
    let checks = [
        Task::VoiceVlan {
            device: "SW1".into(),
            interface: "Fa0/3".into(),
            vlan: 50,
        },
        Task::TunnelVlan {
            device: "SW2".into(),
            interface: "Fa0/3".into(),
            vlan: 200,
        },
    ];
    s.doc.activity = Some(Activity {
        objectives: checks
            .into_iter()
            .enumerate()
            .map(|(i, check)| Objective {
                title: format!("Port policy {}", i + 1),
                points: 5,
                requires: None,
                hint: String::new(),
                check,
            })
            .collect(),
        ..Default::default()
    });
    assert!(s.grade().unwrap().contains("Score 0/10"));
    config(&mut s, "SW1", &["int fa0/3", "switchport voice vlan 50"]);
    assert!(s.grade().unwrap().contains("Score 5/10"));
    config(
        &mut s,
        "SW2",
        &[
            "int fa0/3",
            "switchport access vlan 200",
            "switchport mode dot1q-tunnel",
        ],
    );
    for bytes in [s.doc.to_sbf().unwrap(), s.doc.to_json().into_bytes()] {
        let mut reopened = Studio::open("ports.sund", &bytes).unwrap().0;
        let report = reopened.grade().unwrap();
        assert!(report.contains("Score 10/10"), "{report}");
        cmd(&mut reopened, "SW2", "enable");
        config(&mut reopened, "SW2", &["int fa0/3", "shutdown"]);
        assert!(reopened.grade().unwrap().contains("Score 5/10"));
    }
}

#[test]
fn authenticated_database_rejects_wrong_key_and_modified_final_subset() {
    let mut s = lab();
    config(
        &mut s,
        "SW1",
        &[
            "vtp domain Ocean",
            "vtp password coral",
            "vtp mode server",
            "vlan 25",
            "name Blue",
            "exit",
            "int fa0/2",
            "switchport mode trunk",
        ],
    );
    config(
        &mut s,
        "SW2",
        &[
            "vtp domain Ocean",
            "vtp password reef",
            "vtp mode client",
            "int fa0/1",
            "switchport mode trunk",
        ],
    );
    for bytes in [s.doc.to_json().into_bytes(), s.doc.to_sbf().unwrap()] {
        let mut s = Studio::open("auth.sund", &bytes).unwrap().0;
        cmd(&mut s, "SW2", "enable");
        run(&mut s, 40);
        assert!(sw(&s, 2).vtp.auth_failures > 0);
        assert!(!sw(&s, 2).vlans.contains_key(&25));
        let status = cmd(&mut s, "SW2", "show vtp status");
        assert!(status.contains("Sund HMAC") && !status.contains("reef"));
        config(&mut s, "SW2", &["vtp password coral"]);
        run(&mut s, 35);
        assert_eq!(sw(&s, 2).vlans[&25], "Blue");
        let mut server = sw(&s, 1).vtp.clone();
        server.revision += 1;
        let db = (1..=200).map(|i| (i, format!("Test{i}"))).collect();
        let src = MacAddr([2, 1, 2, 3, 4, 5]);
        let mut frames = server.frames(src, &db);
        assert!(frames.len() > 3);
        let send = |s: &mut Studio, frames: &[Frame]| {
            for f in frames {
                s.net.transmit_as(NodeId(1), 1, f.clone());
            }
            run(s, 1);
        };
        let last = frames.len() - 1;
        frames[last].payload[60] = b'X';
        let rejected = sw(&s, 2).vtp.auth_failures;
        send(&mut s, &frames);
        assert_eq!(sw(&s, 2).vtp.auth_failures, rejected + 1);
        assert_eq!(sw(&s, 2).vlans[&25], "Blue");
        frames[last].payload[60] = b'T';
        send(&mut s, &frames);
        assert_eq!(sw(&s, 2).vlans[&200], "Test200");
        config(&mut s, "SW2", &["no vtp password"]);
        server.revision += 1;
        send(&mut s, &server.frames(src, &db));
        assert!(sw(&s, 2).vtp.revision < server.revision);
    }
}

#[test]
fn grade_vtp_fault_after_password_repair() {
    let mut s = Studio::open(
        "vtp-auth.sund",
        include_bytes!("../../../labs/vtp-auth.sund"),
    )
    .unwrap()
    .0;
    run(&mut s, 65);
    assert!(sw(&s, 1).vtp.auth_failures > 0);
    assert!(s.grade().unwrap().contains("Score 0/10"));
    cmd(&mut s, "SW2", "enable");
    config(&mut s, "SW2", &["vtp password coral"]);
    run(&mut s, 35);
    assert!(s.grade().unwrap().contains("Score 6/10"));
    config(&mut s, "SW2", &["int fa0/3", "switchport access vlan 25"]);
    for b in [s.doc.to_sbf().unwrap(), s.doc.to_json().into_bytes()] {
        let report = Studio::open("vtp-auth.sund", &b)
            .unwrap()
            .0
            .grade()
            .unwrap();
        assert!(report.contains("Score 10/10"), "{report}");
    }
}
