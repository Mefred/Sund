use std::net::Ipv4Addr as Ip;
use sund_app::Studio;
use sund_core::NodeId;
use sund_devices::Router;
fn lab() -> Studio {
    Studio::open("access.sund", include_bytes!("../../../labs/access.sund"))
        .unwrap()
        .0
}
fn cmd(s: &mut Studio, name: &str, line: &str) -> String {
    let out = s.terminal(name, line, false).unwrap().output;
    let start = out
        .iter()
        .rposition(|l| l.ends_with(&format!(" {line}")))
        .unwrap();
    let r = out[start + 1..].join("\n");
    assert!(!r.lines().any(|l| l.starts_with('%')), "{line}: {r}");
    r
}
fn config(s: &mut Studio, commands: &[&str]) {
    for c in commands {
        cmd(s, "R0", c);
    }
}
#[test]
fn trace_and_fragment_probes() {
    let mut s = lab();
    config(
        &mut s,
        &["enable", "conf t", "int gi0/1", "ip mtu 400", "end"],
    );
    let mut s = Studio::open("saved.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    let trace = cmd(&mut s, "PC0", "tracert 10.2.0.10");
    assert!(
        trace.contains("10.1.0.1")
            && trace.contains("Time exceeded")
            && trace.contains("10.2.0.10")
            && trace.contains("Echo reply"),
        "{trace}"
    );
    let p = cmd(&mut s, "PC0", "ping 10.2.0.10 repeat 2 size 900 df-bit");
    assert!(p.contains("Fragmentation needed"), "{p}");
    let p = cmd(&mut s, "PC0", "ping 10.2.0.10 repeat 2 size 900");
    assert!(p.contains("(2/2)"), "{p}");
    let p = cmd(
        &mut s,
        "R0",
        "ping 10.2.0.10 repeat 2 size 112 source 10.1.0.1 timeout 1",
    );
    assert!(p.contains("(2/2)"), "{p}");
    assert!(cmd(&mut s, "PC0", "arp probe 10.1.0.20").contains("duplicate"));
    assert!(cmd(&mut s, "PC0", "arp probe 10.1.0.30").contains("no conflict"));
    cmd(&mut s, "PC0", "arp announce");
    assert!(
        s.net
            .run_bounded(std::time::Duration::from_millis(100), 5000)
    );
    assert!(cmd(&mut s, "PC1", "arp -a").contains("10.1.0.10"));
}
#[test]
fn recursive_equal_cost_and_track() {
    let mut s = lab();
    config(
        &mut s,
        &[
            "enable",
            "conf t",
            "track 7 interface Gi0/1 line-protocol",
            "ip route 192.0.2.1 255.255.255.255 10.1.0.10",
            "ip route 172.16.0.0 255.255.0.0 192.0.2.1 track 7",
            "ip route 172.16.0.0 255.255.0.0 10.1.0.20",
            "ip route 203.0.113.1 255.255.255.255 203.0.113.2",
            "ip route 203.0.113.2 255.255.255.255 203.0.113.1",
            "end",
        ],
    );
    let mut s = Studio::open("saved.sbf", &s.doc.to_sbf().unwrap())
        .unwrap()
        .0;
    let dst = Ip::new(172, 16, 0, 1);
    let paths = |s: &Studio| {
        let stack = &s.net.device_as::<Router>(NodeId(3)).unwrap().stack;
        assert!(stack.lookup_route(Ip::new(203, 0, 113, 1)).is_none());
        (1..=4)
            .map(|n| {
                stack
                    .flow_route(Ip::new(10, 2, 0, n), dst)
                    .unwrap()
                    .gateway
                    .unwrap()
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(paths(&s).len(), 2);
    assert!(cmd(&mut s, "R0", "show track").contains("Up"));
    s.net.disconnect(NodeId(3), 1).unwrap();
    assert_eq!(
        paths(&s).into_iter().collect::<Vec<_>>(),
        vec![Ip::new(10, 1, 0, 20)]
    );
    assert!(cmd(&mut s, "R0", "show track").contains("Down"));
}

#[test]
fn manual_address_conflict_preserves_configuration() {
    let mut s = lab();
    let result = s
        .terminal("PC0", "ipconfig /ip 10.1.0.20 255.255.255.0", false)
        .unwrap()
        .output;
    assert!(
        result.iter().any(|l| l.contains("Duplicate IPv4")),
        "{result:?}"
    );
    assert!(cmd(&mut s, "PC0", "ipconfig").contains("10.1.0.10"));
    cmd(&mut s, "PC0", "ipconfig /ip 10.1.0.30 255.255.255.0");
    assert!(s.net.run_bounded(std::time::Duration::from_secs(1), 5000));
    assert!(cmd(&mut s, "PC1", "arp -a").contains("10.1.0.30"));
}
