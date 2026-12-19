use sund_app::Studio;
use sund_core::NodeId;
fn lab() -> Studio {
    Studio::open("svi.sund", include_bytes!("../../../labs/svi.sund"))
        .unwrap()
        .0
}
fn run(s: &mut Studio, line: &str) -> String {
    let out = s.terminal("SW0", line, false).unwrap().output;
    assert!(
        !out.last().is_some_and(|l| l.contains('%')),
        "{line} {:?}",
        out.last()
    );
    out.join("\n")
}
fn setup(s: &mut Studio) {
    for line in [
        "enable",
        "conf t",
        "int vlan 10",
        "ip add 10.1.0.1 255.255.255.0",
        "no shut",
        "exit",
        "int Vlan20",
        "ip add 10.2.0.1 255.255.255.0",
        "no shut",
        "end",
    ] {
        run(s, line);
    }
}
#[test]
fn routing_requires_active_gateways() {
    let mut s = lab();
    assert!(s.grade().unwrap().contains("Score 0/10"));
    setup(&mut s);
    let report = s.grade().unwrap();
    assert!(report.contains("Score 3/10"), "{report}");
    for line in ["conf t", "ip routing", "end"] {
        run(&mut s, line);
    }
    assert!(run(&mut s, "show ip route").contains("10.2.0.0/24 is directly connected, Vlan20"));
    let report = s.grade().unwrap();
    assert!(report.contains("Score 10/10"), "{report}");
    let mut s = Studio::open("lab.sbf", &s.doc.to_sbf().unwrap()).unwrap().0;
    assert!(s.grade().unwrap().contains("Score 10/10"));
    for line in ["enable", "copy run start", "reload", "enable"] {
        run(&mut s, line);
    }
    assert!(s.grade().unwrap().contains("Score 10/10"));
    for line in ["conf t", "int Vlan20", "shut", "end"] {
        run(&mut s, line);
    }
    assert!(s.grade().unwrap().contains("Score 3/10"));
    for line in ["conf t", "int Vlan20", "no shut", "end"] {
        run(&mut s, line);
    }
    assert!(s.grade().unwrap().contains("Score 10/10"));
    let result = run(&mut s, "ping 10.2.0.10");
    assert!(result.contains("!!!!!"), "{result}");
    assert!(run(&mut s, "show ip arp").contains("Vlan20"));
    s.net.disconnect(NodeId(0), 1).unwrap();
    assert!(
        !run(&mut s, "show ip route")
            .split("SW0# show ip route")
            .last()
            .unwrap()
            .contains("Vlan20")
    );
}
#[test]
fn routed_vlan_acl_survives_reload() {
    let mut s = lab();
    setup(&mut s);
    for line in [
        "conf t",
        "ip routing",
        "access-list 101 deny icmp any host 10.2.0.10 echo",
        "access-list 101 permit ip any any",
        "int vlan 10",
        "ip access-group 101 in",
        "end",
        "copy run start",
        "reload",
        "enable",
    ] {
        run(&mut s, line);
    }
    assert!(s.grade().unwrap().contains("Score 3/10"));
    let result = s.terminal("PC0", "ping 10.2.0.10", false).unwrap();
    assert!(result.output.last().unwrap().contains("100% loss"));
    let show = run(&mut s, "show access-lists");
    assert!(show.contains("4 matches"), "{show}");
    for line in ["conf t", "int vlan 10", "no ip access-group 101 in", "end"] {
        run(&mut s, line);
    }
    assert!(s.grade().unwrap().contains("Score 10/10"));
}
#[test]
fn multilayer_relay_learns_return_path() {
    relay_with(false);
}

#[test]
fn ospf_advertises_passive_client_svi_to_dhcp_server() {
    relay_with(true);
}

fn relay_with(ospf: bool) {
    let mut doc = Studio::relay_lab().unwrap().doc;
    doc.nodes.remove(2);
    doc.positions.remove("R0");
    doc.nodes[1].model = Some(sund_topology::ModelSpec::Profile { id: 17 });
    doc.nodes[1].config = [
        "vlan 10",
        "exit",
        "vlan 20",
        "exit",
        "int gi0/1",
        "switchport access vlan 10",
        "exit",
        "int gi0/2",
        "switchport access vlan 20",
        "exit",
        "int vlan 10",
        "ip address 10.10.0.1 255.255.255.0",
        "ip helper-address 192.0.2.2",
        "no shut",
        "exit",
        "int vlan 20",
        "ip address 192.0.2.1 255.255.255.252",
        "no shut",
        "exit",
        "ip routing",
    ]
    .map(String::from)
    .to_vec();
    doc.nodes[2].config.retain(|l| !l.starts_with("ip route "));
    for i in 1..=2 {
        let cfg = &mut doc.nodes[i].config;
        if ospf {
            cfg.extend(
                ["router ospf 1", "network 0.0.0.0 255.255.255.255 area 0"].map(String::from),
            );
            if i == 1 {
                cfg.push("passive-interface Vlan10".into());
            }
        } else {
            cfg.extend(["router rip", "version 2", "network 192.0.2.0"].map(String::from));
            if i == 1 {
                cfg.push("network 10.0.0.0".into());
            }
        }
        cfg.push("exit".into());
    }
    doc.links.remove(1);
    doc.links[0].b.port = "Gi0/1".into();
    doc.links[1].a = sund_topology::Endpoint::new("SW0", "Gi0/2");
    let mut s = Studio::open("campus.sbf", &doc.to_sbf().unwrap())
        .unwrap()
        .0;
    let result = s.grade().unwrap();
    assert!(result.contains("Score 10/10"), "{result}");
    assert!(s.net.run_bounded(std::time::Duration::from_secs(5), 5000));
    let routes = s
        .terminal("R1", "show ip route", false)
        .unwrap()
        .output
        .join("\n");
    assert!(
        routes.contains(if ospf {
            "10.10.0.0/24 [110/2] via 192.0.2.1"
        } else {
            "10.10.0.0/24 [120/1] via 192.0.2.1"
        }),
        "{routes}"
    );
    assert!(run(&mut s, "show ip dhcp relay").contains("Vlan10 helper address"));
}

#[test]
fn floating_static_tracks_svi_line_protocol() {
    let mut s = lab();
    setup(&mut s);
    for line in [
        "conf t",
        "ip routing",
        "ip route 0.0.0.0 0.0.0.0 10.1.0.254",
        "ip route 0.0.0.0 0.0.0.0 10.2.0.254 150",
        "end",
        "copy run start",
        "reload",
        "enable",
    ] {
        run(&mut s, line);
    }
    assert!(run(&mut s, "show ip route").contains("0.0.0.0/0 [1/0] via 10.1.0.254"));
    for line in ["conf t", "int fa0/1", "shutdown", "end"] {
        run(&mut s, line);
    }
    let result = run(&mut s, "show ip route");
    assert!(
        result.contains("0.0.0.0/0 [150/0] via 10.2.0.254"),
        "{result}"
    );
    for line in ["conf t", "no ip route 0.0.0.0 0.0.0.0", "end"] {
        run(&mut s, line);
    }
    assert!(
        run(&mut s, "show ip route")
            .rsplit("SW0# show ip route")
            .next()
            .unwrap()
            .contains("Gateway of last resort is not set")
    );
}

#[test]
fn l2_hardware_rejects_saved_routing_commands() {
    let mut doc = lab().doc;
    doc.nodes[0].model = Some(sund_topology::ModelSpec::Profile { id: 11 });
    doc.nodes[0].config.push("ip routing".into());
    assert!(doc.build().is_err());
}
