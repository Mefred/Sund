use std::time::Duration;
use sund_app::Studio;
use sund_core::NodeId;
use sund_devices::{RouteKind, Router};
fn command(s: &mut Studio, n: &str, c: &str) -> String {
    let out = s.terminal(n, c, false).unwrap().output;
    assert!(
        !out.last()
            .is_some_and(|l| l.contains('%') && !l.contains("loss")),
        "{c} {:?}",
        out.last()
    );
    out.join("\n")
}
fn configured() -> Studio {
    let mut s = Studio::open("rip.sund", include_bytes!("../../../labs/rip.sund"))
        .unwrap()
        .0;
    assert!(s.grade().unwrap().contains("Score 0/10"));
    for r in ["R0", "R1", "R2"] {
        for c in [
            "enable",
            "conf t",
            "router rip",
            "ver 2",
            "net 192.0.2.0",
            "net 10.0.0.0",
            "end",
        ] {
            command(&mut s, r, c);
        }
    }
    s
}
fn route(s: &Studio) -> Option<RouteKind> {
    s.net
        .device_as::<Router>(NodeId(0))
        .unwrap()
        .stack
        .lookup_route("10.2.0.10".parse().unwrap())
        .map(|r| r.kind)
}
fn tick(s: &mut Studio, n: u64) {
    assert!(s.net.run_bounded(Duration::from_secs(n), 5000));
}
#[test]
fn branch_converges_and_withdraws() {
    let mut s = configured();
    assert_eq!(route(&s), None);
    let mut copy = Studio::open("rip.sbf", &s.doc.to_sbf().unwrap()).unwrap().0;
    assert!(copy.grade().unwrap().contains("Score 10/10"));
    tick(&mut s, 6);
    tick(&mut copy, 6);
    assert_eq!(route(&s), Some(RouteKind::Rip));
    assert_eq!(s.view(0)["events"], copy.view(0)["events"]);
    assert!(command(&mut s, "R0", "show ip route").contains("10.2.0.0/24 [120/2] via 192.0.2.2"));
    assert!(command(&mut s, "PC0", "ping 10.2.0.10").ends_with("(0% loss)"));
    for c in ["conf t", "router rip", "no network 10.0.0.0", "end"] {
        command(&mut s, "R2", c);
    }
    tick(&mut s, 6);
    assert_eq!(route(&s), None);
    assert!(command(&mut s, "PC0", "ping 10.2.0.10").ends_with("(100% loss)"));
}
#[test]
fn invalid_timer_promotes_floating_static() {
    let mut s = configured();
    for c in [
        "conf t",
        "ip route 10.2.0.0 255.255.255.0 192.0.2.2 150",
        "end",
    ] {
        command(&mut s, "R0", c);
    }
    tick(&mut s, 6);
    assert_eq!(route(&s), Some(RouteKind::Rip));
    s.net.disconnect(NodeId(1), 1).unwrap();
    tick(&mut s, 120);
    assert_eq!(route(&s), Some(RouteKind::Rip));
    tick(&mut s, 75);
    assert_eq!(route(&s), Some(RouteKind::Static));
}

#[test]
fn inbound_acl_filters_real_rip_updates() {
    let mut s = configured();
    for c in [
        "conf t",
        "access-list 101 deny udp any any eq 520",
        "access-list 101 permit ip any any",
        "int gi0/1",
        "ip access-group 101 in",
        "end",
    ] {
        command(&mut s, "R0", c);
    }
    tick(&mut s, 65);
    assert_eq!(route(&s), None);
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("ACL 101 in 10 deny"))
    );
    for c in ["conf t", "int gi0/1", "no ip access-group 101 in", "end"] {
        command(&mut s, "R0", c);
    }
    tick(&mut s, 31);
    assert_eq!(route(&s), Some(RouteKind::Rip));
    assert!(command(&mut s, "PC0", "ping 10.2.0.10").ends_with("(0% loss)"));
}

#[test]
fn reload_reuses_the_pending_tick() {
    let mut s = configured();
    tick(&mut s, 10);
    command(&mut s, "R0", "copy running-config startup-config");
    let pending = s.net.pending_events();
    for _ in 0..3 {
        command(&mut s, "R0", "reload");
        command(&mut s, "R0", "enable");
        assert_eq!(s.net.pending_events(), pending);
        assert_eq!(route(&s), None);
    }
    tick(&mut s, 35);
    assert_eq!(route(&s), Some(RouteKind::Rip));
}
