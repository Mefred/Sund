use std::time::Duration;
use sund_app::Studio;
fn lab() -> Studio {
    Studio::open("nat.sund", include_bytes!("../../../labs/nat.sund"))
        .unwrap()
        .0
}
fn cmd(s: &mut Studio, node: &str, line: &str) -> String {
    let lines = s.terminal(node, line, false).unwrap().output;
    let start = lines
        .iter()
        .rposition(|l| l.ends_with(&format!(" {line}")))
        .unwrap();
    let result = lines[start + 1..].join("\n");
    assert!(
        !result.lines().any(|l| l.starts_with('%')),
        "{line} {result}"
    );
    result
}
fn configure(s: &mut Studio, commands: &[&str]) {
    for c in commands {
        cmd(s, "R0", c);
    }
}
fn overload(s: &mut Studio) {
    configure(
        s,
        &[
            "enable",
            "conf t",
            "int gi0/0",
            "ip nat inside",
            "exit",
            "int gi0/1",
            "ip nat outside",
            "exit",
            "access-list 1 permit 10.1.0.0 0.0.0.255",
            "ip nat inside source list 1 interface Gi0/1 overload",
            "end",
        ],
    );
}
fn ping(s: &mut Studio, node: &str, addr: &str, works: bool) {
    let output = cmd(s, node, &format!("ping {addr}"));
    assert!(
        output.contains(if works { "(0% loss)" } else { "(100% loss)" }),
        "{node} -> {addr}: {output}"
    );
}
#[test]
fn overload_two_hosts_clear_and_expire() {
    let mut s = lab();
    ping(&mut s, "PC0", "198.51.100.10", false);
    overload(&mut s);
    for node in ["PC0", "PC1"] {
        ping(&mut s, node, "198.51.100.10", true);
    }
    let table = cmd(&mut s, "R0", "show ip nat translations");
    assert_eq!(table.matches("ICMP").count(), 2, "{table}");
    assert!(
        table.contains("10.1.0.10:")
            && table.contains("10.1.0.20:")
            && table.contains("198.51.100.1:"),
        "{table}"
    );
    cmd(&mut s, "R0", "clear ip nat translation *");
    assert!(!cmd(&mut s, "R0", "sh ip nat trans").contains("ICMP"));
    ping(&mut s, "PC1", "198.51.100.10", true);
    assert!(s.net.run_bounded(Duration::from_secs(100), 10000));
    let stats = cmd(&mut s, "R0", "show ip nat statistics");
    assert!(stats.contains("Expired translations: 1"), "{stats}");
}
#[test]
fn static_proxy_arp_and_pat_survive_reload_and_sbf() {
    let mut s = lab();
    overload(&mut s);
    ping(&mut s, "PC2", "198.51.100.20", false);
    configure(
        &mut s,
        &[
            "conf t",
            "ip nat inside source static 10.1.0.10 198.51.100.20",
            "end",
            "copy run start",
            "reload",
            "enable",
        ],
    );
    ping(&mut s, "PC2", "198.51.100.20", true);
    ping(&mut s, "PC0", "198.51.100.10", true);
    assert!(!cmd(&mut s, "R0", "show ip nat translations").contains("ICMP"));
    let mut copy = Studio::open("lab.sbf", &s.doc.to_sbf().unwrap()).unwrap().0;
    assert!(copy.grade().unwrap().contains("Score 10/10"));
    configure(
        &mut s,
        &[
            "conf t",
            "no ip nat inside source static 10.1.0.10 198.51.100.20",
            "end",
        ],
    );
    ping(&mut s, "PC2", "198.51.100.20", false);
}
#[test]
fn pat_acl_and_egress_acl_use_correct_address_spaces() {
    let mut s = lab();
    overload(&mut s);
    configure(
        &mut s,
        &[
            "conf t",
            "no access-list 1",
            "access-list 1 deny host 10.1.0.10",
            "access-list 1 permit any",
            "access-list 101 permit icmp host 198.51.100.1 any",
            "int gi0/1",
            "ip access-group 101 out",
            "end",
        ],
    );
    ping(&mut s, "PC0", "198.51.100.10", false);
    ping(&mut s, "PC1", "198.51.100.10", true);
    let table = cmd(&mut s, "R0", "show ip nat translations");
    assert!(!table.contains("10.1.0.10:"));
    configure(
        &mut s,
        &[
            "conf t",
            "no ip nat inside source list 1 interface Gi0/1 overload",
            "end",
        ],
    );
    ping(&mut s, "PC1", "198.51.100.10", false);
}

#[test]
fn dns_replies_return_through_pat_without_a_private_route() {
    let mut d = lab().doc;
    let server = &mut d.nodes[4];
    server.kind = "router".into();
    server.config = [
        "int gi0/0",
        "ip address 198.51.100.10 255.255.255.0",
        "no shutdown",
        "exit",
        "ip host example.test 198.51.100.10",
    ]
    .map(String::from)
    .to_vec();
    d.links[3].b.port = "Gi0/0".into();
    let mut s = Studio::open("dns.sbf", &d.to_sbf().unwrap()).unwrap().0;
    overload(&mut s);
    for pc in ["PC0", "PC1"] {
        cmd(&mut s, pc, "ipconfig /dns 198.51.100.10");
        ping(&mut s, pc, "example.test", true);
    }
    let table = cmd(&mut s, "R0", "show ip nat translations");
    assert_eq!(table.matches("UDP").count(), 2, "{table}");
    assert_eq!(table.matches("ICMP").count(), 2);
}
#[test]
fn grading_requires_a_dynamic_binding_for_the_probe() {
    let mut s = lab();
    assert!(s.grade().unwrap().contains("Score 0/10"));
    overload(&mut s);
    assert!(s.grade().unwrap().contains("Score 5/10"));
    assert!(!cmd(&mut s, "R0", "show ip nat translations").contains("ICMP"));
    configure(
        &mut s,
        &[
            "conf t",
            "ip nat inside source static 10.1.0.20 198.51.100.30",
            "end",
        ],
    );
    ping(&mut s, "PC1", "198.51.100.10", true);
    assert!(s.grade().unwrap().contains("Score 0/10"));
}

#[test]
fn static_changes_preserve_other_hosts_sessions() {
    let mut s = lab();
    overload(&mut s);
    for host in ["PC0", "PC1"] {
        ping(&mut s, host, "198.51.100.10", true);
    }
    for command in [
        "ip nat inside source static 10.1.0.10 198.51.100.20",
        "no ip nat inside source static 10.1.0.10 198.51.100.20",
    ] {
        configure(&mut s, &["conf t", command, "end"]);
        let table = cmd(&mut s, "R0", "show ip nat translations");
        assert!(
            table.contains("10.1.0.20:") && !table.contains("10.1.0.10:"),
            "{table}"
        );
    }
    assert!(s.net.run_bounded(Duration::from_secs(100), 10000));
    assert!(!cmd(&mut s, "R0", "show ip nat translations").contains("ICMP"));
}
