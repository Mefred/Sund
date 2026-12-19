use sund_app::Studio;
const DENY: &str = "access-list 101 deny icmp host 10.1.0.10 host 10.2.0.10 echo";
fn cmd(s: &mut Studio, n: &str, line: &str) -> String {
    let result = s.terminal(n, line, false).unwrap().output;
    assert!(
        !result.last().is_some_and(|l| l.starts_with('%')),
        "{} {:?}",
        line,
        result.last()
    );
    result.join("\n")
}
fn router(s: &mut Studio, lines: &[&str]) {
    for l in lines {
        cmd(s, "R0", l);
    }
}
fn test_ping(s: &mut Studio, n: &str, to: &str, pass: bool) {
    let text = cmd(s, n, &format!("ping {to}"));
    assert!(
        text.ends_with(if pass { "(0% loss)" } else { "(100% loss)" }),
        "{text}"
    );
}
#[test]
fn filter_roundtrip() {
    let mut s = Studio::access_lab().unwrap();
    assert!(s.grade().unwrap().contains("Score 4/10"));
    router(
        &mut s,
        &[
            "enable",
            "conf t",
            DENY,
            "access-list 101 permit ip any any",
            "int gi0/0",
            "ip access-group 101 in",
            "end",
        ],
    );
    let report = s.grade().unwrap();
    assert!(report.contains("Score 10/10"), "{report}");
    let out = cmd(&mut s, "R0", "show access-lists");
    assert!(out.contains("echo (0 matches)"), "{out}");
    test_ping(&mut s, "PC0", "10.2.0.10", false);
    test_ping(&mut s, "PC1", "10.2.0.10", true);
    test_ping(&mut s, "PC2", "10.1.0.10", true);
    assert!(cmd(&mut s, "R0", "sh ip acc 101").contains("echo (4 matches)"));
    assert!(cmd(&mut s, "R0", "show run").contains(DENY));
    assert!(
        s.net
            .log()
            .entries()
            .any(|e| e.text.contains("ACL 101 in 10 deny"))
    );
    for bytes in [s.doc.to_json().into_bytes(), s.doc.to_sbf().unwrap()] {
        let (mut t, _) = Studio::open("test.sund", &bytes).unwrap();
        assert_eq!(s.doc, t.doc);
        assert!(t.grade().unwrap().contains("Score 10/10"));
        test_ping(&mut t, "PC0", "10.2.0.10", false);
    }
    router(
        &mut s,
        &[
            "clear access-list counters 101",
            "conf t",
            "int gi0/0",
            "no ip access-group 101 in",
            "end",
        ],
    );
    test_ping(&mut s, "PC0", "10.2.0.10", true);
    assert!(s.grade().unwrap().contains("Score 4/10"));
}
#[test]
fn implicit_drop_cannot_earn_credit() {
    let mut s = Studio::access_lab().unwrap();
    router(
        &mut s,
        &[
            "enable",
            "conf t",
            "access-list 101 permit udp any any eq domain",
            "int gi0/1",
            "ip access-group 101 out",
            "end",
        ],
    );
    test_ping(&mut s, "PC0", "10.2.0.10", false);
    assert!(cmd(&mut s, "R0", "show access-lists").contains("implicit deny (4 matches)"));
    assert!(s.grade().unwrap().contains("Score 0/10"));
    router(&mut s, &["conf t", "no access-list 101", "end"]);
    test_ping(&mut s, "PC0", "10.2.0.10", true);
    router(
        &mut s,
        &["conf t", "access-list 101 permit ip any any", DENY, "end"],
    );
    test_ping(&mut s, "PC0", "10.2.0.10", true);
    assert!(s.grade().unwrap().contains("Score 4/10"));
}
#[test]
fn standard_wildcard_and_bad_syntax() {
    let mut s = Studio::access_lab().unwrap();
    router(
        &mut s,
        &[
            "enable",
            "conf t",
            "access-list 5 deny 10.1.0.0 0.0.0.15",
            "access-list 5 permit any",
            "int gi0/1",
            "ip access-group 5 out",
            "end",
        ],
    );
    test_ping(&mut s, "PC0", "10.2.0.10", false);
    test_ping(&mut s, "PC1", "10.2.0.10", true);
    router(&mut s, &["conf t"]);
    let before = s.doc.clone();
    for line in [
        "access-list 101 deny tcp any any eq 90000",
        "access-list 15 permit ip any any",
        "access-list 400 deny any",
        "access-list 101 permit udp any any garbage",
    ] {
        let result = s.terminal("R0", line, false).unwrap();
        assert!(result.output.last().unwrap().starts_with('%'));
    }
    assert_eq!(before, s.doc);
}

#[test]
fn cache_respects_ttl_and_explicit_queries() {
    let mut s = Studio::access_lab().unwrap();
    router(
        &mut s,
        &[
            "enable",
            "conf t",
            "ip host target.example 10.2.0.10",
            "end",
        ],
    );
    cmd(&mut s, "PC0", "ipconfig /dns 10.1.0.1");
    test_ping(&mut s, "PC0", "target.example", true);
    assert!(cmd(&mut s, "PC0", "ipconfig /displaydns").contains("target.example A"));
    router(
        &mut s,
        &[
            "conf t",
            "access-list 105 deny udp any any eq domain",
            "access-list 105 permit ip any any",
            "int gi0/0",
            "ip access-group 105 in",
            "end",
        ],
    );
    test_ping(&mut s, "PC0", "TARGET.EXAMPLE", true);
    let hits = |s: &Studio| {
        s.net
            .log()
            .entries()
            .filter(|e| e.text.contains("ACL 105 in"))
            .count()
    };
    assert_eq!(hits(&s), 0);
    let _ = s.terminal("PC0", "nslookup target.example", false);
    assert!(hits(&s) > 0);
    // This topology has no periodic tasks, so drive the clock with actual traffic.
    for _ in 0..31 {
        test_ping(&mut s, "PC1", "10.2.0.10", true);
    }
    assert!(cmd(&mut s, "PC0", "ipconfig /displaydns").ends_with("cache is empty."));
    let old = hits(&s);
    let _ = s.terminal("PC0", "ping target.example", false);
    assert!(hits(&s) > old);
}
#[test]
fn operational_filters() {
    let mut s = Studio::access_lab().unwrap();
    router(
        &mut s,
        &[
            "enable",
            "conf t",
            DENY,
            "access-list 101 permit ip any any",
            "end",
        ],
    );
    let out = cmd(&mut s, "R0", "show access-lists | include echo");
    assert!(out.ends_with("echo (0 matches)"), "{out}");
    assert!(!out.contains("implicit deny"));
    assert!(
        cmd(&mut s, "R0", "sh access-lists | begin permit").ends_with("implicit deny (0 matches)")
    );
    let mut bad = s.doc.clone();
    bad.nodes[3]
        .config
        .push("access-list 101 invalid icmp any".into());
    assert!(bad.build().is_err());
}
