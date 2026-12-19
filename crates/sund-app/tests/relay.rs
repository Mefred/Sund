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
