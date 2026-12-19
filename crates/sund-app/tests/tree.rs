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
