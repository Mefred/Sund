use sund_app::{Edit, Studio, empty};
use sund_topology::Endpoint;
fn cmd(s: &mut Studio, n: &str, line: &str) -> String {
    let t = s.terminal(n, line, false).unwrap();
    assert!(
        !t.output.iter().any(|l| l.starts_with('%')),
        "{line}: {:?}",
        t.output
    );
    t.output.join("\n")
}
fn lab() -> Studio {
    let mut s = Studio::new(empty()).unwrap();
    for model in ["pc", "pc", "switch", "switch", "pc"] {
        s.edit(Edit::Add {
            model: model.into(),
            x: 0,
            y: 0,
        })
        .unwrap();
    }
    for (a, b) in [
        ("PC0", "SW0"),
        ("PC1", "SW1"),
        ("SW0", "SW1"),
        ("PC2", "SW0"),
    ] {
        s.edit(Edit::Connect {
            a: Endpoint::new(a, ""),
            b: Endpoint::new(b, ""),
            mbps: None,
        })
        .unwrap();
    }
    for i in 0..3 {
        cmd(
            &mut s,
            &format!("PC{i}"),
            &format!("ipconfig /ip 10.0.0.{} 255.255.255.0", i + 1),
        );
    }
    for n in ["SW0", "SW1"] {
        for line in [
            "enable",
            "conf t",
            "interface fa0/1",
            "switchport access vlan 10",
            "exit",
            "interface fa0/2",
            "switchport mode trunk",
            "switchport trunk allowed vlan 10,20",
            "end",
        ] {
            cmd(&mut s, n, line);
        }
    }
    assert!(s.skip_minute());
    s
}
#[test]
fn trunk_lab() {
    let mut s = lab();
    assert!(cmd(&mut s, "PC0", "ping 10.0.0.2").contains("Received = 4"));
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.flight.is_some() && e.text.contains("vlan 10"))
    );
    assert!(cmd(&mut s, "PC2", "ping 10.0.0.2").contains("Received = 0"));
    for n in ["SW0", "SW1"] {
        for l in [
            "conf t",
            "interface fa0/2",
            "switchport trunk native vlan 10",
            "end",
        ] {
            cmd(&mut s, n, l);
        }
    }
    let start = s.net.log().total();
    assert!(cmd(&mut s, "PC0", "ping 10.0.0.2").ends_with("(0% loss)"));
    assert!(
        !s.net
            .log()
            .since(start)
            .any(|e| e.flight.is_some() && e.text.contains("vlan 10"))
    );
    for l in [
        "conf t",
        "interface fa0/2",
        "switchport trunk allowed vlan remove 10",
        "end",
    ] {
        cmd(&mut s, "SW1", l);
    }
    assert!(cmd(&mut s, "SW1", "show interfaces trunk").contains("allowed 20"));
    let (mut s, _) = Studio::open("x.sund", s.doc.to_json().as_bytes()).unwrap();
    assert!(s.skip_minute());
    assert!(cmd(&mut s, "PC0", "ping 10.0.0.2").contains("Received = 0"));
}
#[test]
fn dynamic_security() {
    let mut s = lab();
    for n in ["SW0", "SW1"] {
        for l in [
            "conf t",
            "interface fa0/2",
            "switchport access vlan 10",
            "exit",
            "interface fa0/3",
            "switchport access vlan 10",
            "end",
        ] {
            cmd(&mut s, n, l);
        }
    }
    for l in [
        "conf t",
        "interface fa0/2",
        "switchport port-security",
        "switchport port-security violation restrict",
        "end",
    ] {
        cmd(&mut s, "SW1", l);
    }
    assert!(cmd(&mut s, "PC0", "ping 10.0.0.2").contains("Received = 4"));
    assert!(cmd(&mut s, "PC2", "ping 10.0.0.2").contains("Received = 0"));
    let show = cmd(&mut s, "SW1", "show port-security");
    assert!(show.contains("1/1 up restrict") && !show.ends_with("violations 0"));
    for l in [
        "conf t",
        "interface fa0/2",
        "switchport port-security maximum 2",
        "end",
    ] {
        cmd(&mut s, "SW1", l);
    }
    assert!(cmd(&mut s, "PC2", "ping 10.0.0.2").contains("Received = 4"));
}
#[test]
fn longest_prefix_and_floating_static() {
    let mut s = Studio::new(empty()).unwrap();
    s.edit(Edit::Add {
        model: "router".into(),
        x: 0,
        y: 0,
    })
    .unwrap();
    for l in [
        "enable",
        "conf t",
        "ip route 0.0.0.0 0.0.0.0 10.1.0.2",
        "ip route 0.0.0.0 0.0.0.0 10.2.0.2 200",
        "interface gi0/0",
        "ip address 10.1.0.1 255.255.255.0",
        "no shutdown",
        "exit",
        "interface gi0/1",
        "ip address 10.2.0.1 255.255.255.0",
        "no shutdown",
        "end",
    ] {
        cmd(&mut s, "R0", l);
    }
    let route = |s: &Studio, ip: &str| {
        s.net
            .device_as::<sund_devices::Router>(s.net.node_by_name("R0").unwrap())
            .unwrap()
            .stack
            .lookup_route(ip.parse().unwrap())
            .unwrap()
    };
    assert_eq!(route(&s, "10.2.0.3").distance, 0);
    assert_eq!(route(&s, "192.0.2.1").distance, 1);
    for l in ["conf t", "interface gi0/0", "shutdown", "end"] {
        cmd(&mut s, "R0", l);
    }
    assert_eq!(route(&s, "192.0.2.1").distance, 200);
    assert!(cmd(&mut s, "R0", "show ip route").contains("[200/0] via 10.2.0.2"));
    let (mut s, _) = Studio::open("lab.sbf", &s.doc.to_sbf().unwrap()).unwrap();
    assert_eq!(route(&s, "192.0.2.1").out_iface, 1);
    for l in ["enable", "conf t", "interface gi0/0", "no shutdown", "end"] {
        cmd(&mut s, "R0", l);
    }
    assert_eq!(route(&s, "192.0.2.1").out_iface, 0);
}

#[test]
fn router_on_a_stick_graded_round_trip() {
    use sund_activity::{Activity, Objective, Task};
    let mut s = Studio::new(empty()).unwrap();
    for model in ["pc", "pc", "switch", "1941"] {
        s.edit(Edit::Add {
            model: model.into(),
            x: 0,
            y: 0,
        })
        .unwrap();
    }
    for a in ["PC0", "PC1", "R0"] {
        s.edit(Edit::Connect {
            a: Endpoint::new(a, ""),
            b: Endpoint::new("SW0", ""),
            mbps: None,
        })
        .unwrap();
    }
    cmd(
        &mut s,
        "PC0",
        "ipconfig /ip 10.0.10.2 255.255.255.0 /gw 10.0.10.1",
    );
    cmd(
        &mut s,
        "PC1",
        "ipconfig /ip 10.0.20.2 255.255.255.0 /gw 10.0.20.1",
    );
    for line in [
        "enable",
        "conf t",
        "interface fa0/1",
        "switchport access vlan 10",
        "exit",
        "interface fa0/2",
        "switchport access vlan 20",
        "exit",
        "interface fa0/3",
        "switchport mode trunk",
        "switchport trunk allowed vlan 10,20",
        "switchport trunk native vlan 20",
        "end",
    ] {
        cmd(&mut s, "SW0", line);
    }
    for line in [
        "enable",
        "conf t",
        "ipv6 unicast-routing",
        "interface gi0/0.11",
        "encapsulation dot1Q 10",
        "ipv6 address 2001:db8:10::1/64",
        "ip address 10.0.10.1 255.255.255.0",
        "exit",
        "interface gi0/0.22",
        "encapsulation dot1Q 20 native",
        "ipv6 address 2001:db8:20::1/64",
        "ip address 10.0.20.1 255.255.255.0",
        "end",
    ] {
        cmd(&mut s, "R0", line);
    }
    let checks = [
        Task::TrunkVlan {
            device: "SW0".into(),
            interface: "Fa0/3".into(),
            vlan: 10,
        },
        Task::InterfaceAddress {
            device: "R0".into(),
            interface: "Gi0/0.22".into(),
            network: "10.0.20.0".parse().unwrap(),
            mask: "255.255.255.0".parse().unwrap(),
        },
        Task::Connectivity {
            from: "PC0".into(),
            to: "10.0.20.2".parse().unwrap(),
            min_success_pct: 100,
        },
    ];
    s.edit(Edit::Activity {
        activity: Some(Activity {
            instructions: "Route across VLANs".into(),
            objectives: checks
                .into_iter()
                .enumerate()
                .map(|(i, check)| Objective {
                    title: format!("Check {i}"),
                    points: 10,
                    requires: i.checked_sub(1),
                    hint: "Inspect the trunk".into(),
                    check,
                })
                .collect(),
            ..Default::default()
        }),
    })
    .unwrap();
    let count = s.net.log().total();
    assert!(s.grade().unwrap().contains("Score 20/30"));
    assert_eq!(s.net.log().total(), count);
    assert!(cmd(&mut s, "PC0", "ping 10.0.20.2").contains("Received = 0"));
    for line in ["conf t", "interface gi0/0", "no shutdown", "end"] {
        cmd(&mut s, "R0", line);
    }
    let report = s.grade().unwrap();
    assert!(report.contains("Score 30/30"), "{report}");
    for (pc, v) in [("PC0", 10), ("PC1", 20)] {
        cmd(&mut s, pc, &format!("ipconfig /ipv6 2001:db8:{v}::2/64"));
        cmd(&mut s, pc, &format!("ipconfig /gw6 2001:db8:{v}::1"));
    }
    let (mut copy, _) = Studio::open("activity.sbf", &s.doc.to_sbf().unwrap()).unwrap();
    assert_eq!(copy.doc, s.doc);
    assert!(copy.grade().unwrap().contains("Score 30/30"));
    assert!(cmd(&mut copy, "PC0", "ping 2001:db8:20::2").contains("Received = 4"));
    assert!(cmd(&mut copy, "PC0", "ping 10.0.20.2").contains("Received = 4"));
    assert!(
        copy.net
            .log()
            .entries()
            .any(|e| e.text.contains("vlan 10") && e.text.contains("ttl 127"))
    );
    assert!(
        !copy
            .net
            .log()
            .entries()
            .any(|e| e.flight.is_some() && e.text.contains("vlan 20"))
    );
}

#[test]
fn security_shutdown_and_recovery() {
    let mut s = lab();
    for n in ["SW0", "SW1"] {
        for l in [
            "conf t",
            "interface fa0/2",
            "switchport access vlan 10",
            "exit",
            "interface fa0/3",
            "switchport access vlan 10",
            "end",
        ] {
            cmd(&mut s, n, l);
        }
    }
    for l in [
        "conf t",
        "interface fa0/2",
        "switchport port-security",
        "end",
    ] {
        cmd(&mut s, "SW1", l);
    }
    assert!(cmd(&mut s, "PC0", "ping 10.0.0.2").contains("Received = 4"));
    assert!(cmd(&mut s, "PC2", "ping 10.0.0.2").contains("Received = 0"));
    assert!(cmd(&mut s, "SW1", "show port-security").contains("err-disabled"));
    assert!(cmd(&mut s, "PC0", "ping 10.0.0.2").contains("Received = 0"));
    for l in [
        "conf t",
        "interface fa0/2",
        "shutdown",
        "no shutdown",
        "end",
    ] {
        cmd(&mut s, "SW1", l);
    }
    assert!(cmd(&mut s, "PC0", "ping 10.0.0.2").contains("Received = 4"));
}
