use sund_app::Studio;
use sund_core::NodeId;
fn lab() -> Studio {
    Studio::open(
        "routed.sund",
        include_bytes!("../../../labs/routed-bundle.sund"),
    )
    .unwrap()
    .0
}
fn cmd(s: &mut Studio, n: &str, c: &str) -> String {
    let rows = s.terminal(n, c, false).unwrap().output;
    let r = rows
        .iter()
        .rev()
        .take_while(|l| !l.ends_with(c))
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!r.starts_with('%'), "{n} {c}: {r}");
    r
}
fn configure(s: &mut Studio, modes: [&str; 2]) {
    for (i, m) in modes.iter().enumerate() {
        let n = format!("SW{i}");
        let j = i + 1;
        for c in [
            "enable",
            "conf t",
            "int fa0/1",
            "no switchport",
            &format!("channel-group 1 mode {m}"),
            "exit",
            "int fa0/2",
            "no switchport",
            &format!("channel-group 1 mode {m}"),
            "exit",
            "int po1",
            &format!("ip address 10.12.0.{j} 255.255.255.252"),
            &format!("ipv6 address 2001:db8:12::{j}/64"),
            "end",
        ] {
            cmd(s, &n, c);
        }
    }
}
fn advance(s: &mut Studio) {
    assert!(s.net.run_bounded(std::time::Duration::from_secs(20), 10000));
}
fn ping(s: &mut Studio) {
    advance(s);
    for target in ["10.2.0.10", "2001:db8:2::10"] {
        let r = cmd(s, "PC0", &format!("ping {target}"));
        assert!(
            r.contains("Received = 4") || r.contains("4 received"),
            "{target} {r}"
        );
    }
}
#[test]
fn routed_uplinks() {
    for modes in [
        ["active", "active"],
        ["active", "passive"],
        ["on", "on"],
        ["desirable", "auto"],
    ] {
        let mut s = lab();
        configure(&mut s, modes);
        advance(&mut s);
        let r = cmd(&mut s, "SW0", "show ip interface brief");
        assert!(r.contains("10.12.0.1") && r.contains("10.1.0.1"), "{r}");
        ping(&mut s);
        s.net.disconnect(NodeId(0), 0).unwrap();
        ping(&mut s);
        s.net.disconnect(NodeId(0), 1).unwrap();
        advance(&mut s);
        let r = cmd(&mut s, "SW0", "show ip route");
        assert!(!r.contains("10.12.0.0/30"), "{r}");
    }
}
#[test]
fn grade_reopen_reload() {
    let mut s = lab();
    assert!(s.grade().unwrap().contains("Score 0/10"));
    configure(&mut s, ["active", "active"]);
    for b in [s.doc.to_sbf().unwrap(), s.doc.to_json().into_bytes()] {
        let mut r = Studio::open("campus.sund", &b).unwrap().0;
        let report = r.grade().unwrap();
        assert!(report.contains("Score 10/10"), "{report}");
        for n in ["SW0", "SW1"] {
            for c in ["enable", "copy run start", "reload"] {
                cmd(&mut r, n, c);
            }
        }
        ping(&mut r);
    }
}

#[test]
fn switched_ports_and_members_cannot_alias_routed_bindings() {
    let mut s = lab();
    for c in [
        "enable",
        "conf t",
        "int vlan 10",
        "ip address 192.0.2.1 255.255.255.0",
        "exit",
        "int fa0/1",
    ] {
        cmd(&mut s, "SW0", c);
    }
    let reject = |s: &mut Studio, c: &str| {
        let r = s.terminal("SW0", c, false).unwrap().output.pop().unwrap();
        assert!(r.starts_with('%'), "{c}: {r}");
    };
    reject(&mut s, "ip address 10.20.0.1 255.255.255.0");
    cmd(&mut s, "SW0", "no switchport");
    reject(&mut s, "switchport access vlan 10");
    reject(&mut s, "ip address 192.0.2.2 255.255.255.0");
    cmd(&mut s, "SW0", "channel-group 1 mode active");
    reject(&mut s, "ip address 10.20.0.1 255.255.255.0");
    cmd(&mut s, "SW0", "exit");
    cmd(&mut s, "SW0", "int fa0/2");
    reject(&mut s, "channel-group 1 mode active");
    cmd(&mut s, "SW0", "end");
    let r = cmd(&mut s, "SW0", "show ip interface brief");
    assert!(
        r.contains("192.0.2.1") && r.contains("10.1.0.1") && !r.contains("10.20.0.1"),
        "{r}"
    );
}
