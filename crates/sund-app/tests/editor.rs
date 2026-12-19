use sund_app::{Edit, Studio, demo_spec, empty};
use sund_topology::Endpoint;
#[test]
fn save_reopen_and_undo() {
    let mut s = Studio::new(demo_spec()).unwrap();
    let p = s.doc.positions.clone();
    s.edit(Edit::Move {
        positions: [("PC0".into(), (20, -60))].into(),
    })
    .unwrap();
    s.edit(Edit::Undo).unwrap();
    assert_eq!(p, s.doc.positions);
    s.edit(Edit::Redo).unwrap();
    s.edit(Edit::Duplicate {
        names: vec!["PC0".into(), "SW0".into()],
    })
    .unwrap();
    assert_eq!(s.net.links().len(), 3);
    let (t, _) = Studio::open("lab.sund", s.doc.to_json().as_bytes()).unwrap();
    assert_eq!(s.doc, t.doc);
}
#[test]
fn switch_loop_converges() {
    let mut s = Studio::new(empty()).unwrap();
    for x in 0..3 {
        s.edit(Edit::Add {
            model: "switch".into(),
            x,
            y: 0,
        })
        .unwrap();
    }
    let wire = |a, b| Edit::Connect {
        a: Endpoint::new(a, ""),
        b: Endpoint::new(b, ""),
        mbps: None,
    };
    s.edit(wire("SW0", "SW1")).unwrap();
    s.edit(wire("SW1", "SW2")).unwrap();
    s.edit(wire("SW2", "SW0")).unwrap();
    assert!(s.skip_minute());
    assert_eq!(s.net.links().len(), 3);
    assert!(
        s.tree_label(sund_core::NodeId(2), 0)
            .unwrap()
            .contains("Alternate · Blocking")
    );
}
#[test]
fn terminals_and_config_persist() {
    let mut s = Studio::new(demo_spec()).unwrap();
    for line in ["enable", "configure terminal", "hostname Core"] {
        s.terminal("SW0", line, false).unwrap();
    }
    let reply = s.terminal("PC0", "ping 192.168.1.2", false).unwrap();
    assert!(reply.output.join(" ").contains("Received = 4"));
    assert_eq!(
        s.terminal("SW0", "", false).unwrap().prompt,
        "Core(config)#"
    );
    let (mut t, _) = Studio::open("lab.sund", s.doc.to_json().as_bytes()).unwrap();
    assert_eq!(t.terminal("SW0", "", false).unwrap().prompt, "Core>");
    let count = s.net.log().total();
    assert!(s.view(count)["events"].as_array().unwrap().is_empty());
}

#[test]
fn stepped_ping_matches_console() {
    let mut a = Studio::new(demo_spec()).unwrap();
    let mut b = Studio::new(demo_spec()).unwrap();
    a.queue_ping("PC0", "192.168.1.2").unwrap();
    assert_eq!(a.net.stats().events_processed, 0);
    assert!(a.net.pending_events() > 0);
    assert_eq!(a.advance(1), 1);
    while a.advance(32) > 0 {}
    b.terminal("PC0", "ping 192.168.1.2", false).unwrap();
    assert_eq!(a.view(0), b.view(0));
}

#[test]
fn undo_move_retains_subsequent_configuration() {
    let mut s = Studio::new(demo_spec()).unwrap();
    s.edit(Edit::Move {
        positions: [("PC0".into(), (0, 0))].into(),
    })
    .unwrap();
    s.terminal("PC0", "ipconfig /dns 10.0.0.1", false).unwrap();
    s.edit(Edit::Undo).unwrap();
    assert_eq!(s.view(0)["nodes"][0]["dns"], "10.0.0.1");
}
