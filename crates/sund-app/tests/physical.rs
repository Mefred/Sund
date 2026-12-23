use sund_app::Studio;
use sund_core::NodeId;
use sund_packet::{EtherType, Frame, MacAddr};
use sund_sim::link::{DropReason, TransmitOutcome};
fn command(s: &mut Studio, n: &str, c: &str) -> String {
    let lines = s.terminal(n, c, false).unwrap().output;
    assert!(
        !lines.last().unwrap().starts_with('%'),
        "{n} {c}: {lines:?}"
    );
    lines.join("\n")
}
fn set(s: &mut Studio, n: &str, commands: &[&str]) {
    command(s, n, "conf t");
    command(s, n, "int fa0/1");
    for c in commands {
        command(s, n, c);
    }
    command(s, n, "end");
}
fn send(s: &mut Studio, n: u32, len: usize) -> TransmitOutcome {
    s.net.transmit_as(
        NodeId(n),
        0,
        Frame::new(
            MacAddr([255; 6]),
            MacAddr([2, 0, 0, 0, 0, n as u8]),
            EtherType::Other(0x9000),
            vec![0; len],
        ),
    )
}
#[test]
fn speed_mismatch_shared_medium_mtu_and_replay() {
    let mut s = Studio::triangle().unwrap();
    for n in ["SW0", "SW1"] {
        command(&mut s, n, "enable");
    }
    set(&mut s, "SW0", &["speed 10", "duplex half", "mtu 9000"]);
    set(&mut s, "SW1", &["speed 100", "duplex half"]);
    assert!(matches!(
        send(&mut s, 0, 64),
        TransmitOutcome::Dropped(DropReason::Incompatible)
    ));
    set(&mut s, "SW1", &["speed auto", "duplex full"]);
    assert_eq!(s.net.physical_link(NodeId(0), 0).unwrap().rate, 0);
    set(&mut s, "SW1", &["duplex auto", "mtu 1500"]);
    assert!(matches!(
        send(&mut s, 0, 2000),
        TransmitOutcome::Dropped(DropReason::Oversize)
    ));
    set(&mut s, "SW1", &["mtu 9000"]);
    for b in [s.doc.to_json().into_bytes(), s.doc.to_sbf().unwrap()] {
        let mut r = Studio::open("physical.sund", &b).unwrap().0;
        command(&mut r, "SW0", "enable");
        let state = command(&mut r, "SW0", "show interfaces fa0/1");
        assert!(
            state.contains("Half-duplex, 10 Mb/s") && state.contains("MTU 9000"),
            "{state}"
        );
        assert_eq!(send(&mut r, 0, 8000), TransmitOutcome::Queued);
        assert_eq!(send(&mut r, 1, 8000), TransmitOutcome::Queued);
        let l = r.net.physical_link(NodeId(0), 0).unwrap();

        assert_eq!(l.directions.iter().map(|d| d.queue_len()).sum::<usize>(), 2);
        assert!(r.net.run_bounded(std::time::Duration::from_millis(30), 500));
        let l = r.net.physical_link(NodeId(0), 0).unwrap();
        assert!(l.collisions > 0);
        assert_eq!(l.excessive_drops, 0);
        assert!(
            l.directions
                .iter()
                .all(|d| !d.is_busy() && d.queue_len() == 0)
        );
    }
}

#[test]
fn serial_and_ethernet_cannot_share_a_link() {
    let mut net = sund_sim::Network::new();
    for n in ["A", "B"] {
        net.add_node(n, |id, name| {
            Box::new(sund_devices::Router::new(id, name, 1, 1))
        })
        .unwrap();
    }
    let cfg = || sund_sim::link::LinkConfig::ethernet(100_000_000);
    assert!(net.connect((NodeId(0), 0), (NodeId(1), 1), cfg()).is_err());
    assert!(net.connect((NodeId(0), 1), (NodeId(1), 1), cfg()).is_ok());
}

#[test]
fn carrier_contention_replays_without_duplicate_delivery() {
    use std::time::Duration;
    let trial = |stagger| {
        let mut s = Studio::triangle().unwrap();
        command(&mut s, "SW0", "enable");
        set(&mut s, "SW0", &["duplex half"]);
        assert!(s.net.run_bounded(Duration::from_millis(100), 500));
        let base = s.net.physical_link(NodeId(0), 0).unwrap().collisions;
        send(&mut s, 0, 1400);
        if stagger {
            while !s.net.physical_link(NodeId(0), 0).unwrap().directions[0].is_busy() {
                assert!(s.net.step().is_some());
            }
        }
        send(&mut s, 1, 1400);
        assert!(s.net.run_bounded(Duration::from_millis(5), 500));
        let link = s.net.physical_link(NodeId(0), 0).unwrap();
        assert_eq!(link.collisions > base, !stagger);
        let count = link.collisions;
        let arrivals = s
            .net
            .log()
            .entries()
            .filter(|e| {
                matches!(e.kind, sund_sim::LogKind::FrameRx)
                    && e.text.contains("9000")
                    && e.port == Some(0)
                    && matches!(e.node, Some(NodeId(0 | 1)))
            })
            .map(|e| (e.time, e.node))
            .collect::<Vec<_>>();
        assert_eq!(arrivals.len(), 2, "{arrivals:?}");
        assert_ne!(arrivals[0].1, arrivals[1].1);
        assert!(
            command(&mut s, "SW0", "show interfaces fa0/1")
                .contains(&format!("{count} collisions"))
        );
        arrivals
    };
    assert_eq!(trial(false), trial(false));
    trial(true);
}
#[test]
fn duplex_upgrade_releases_reverse_queue() {
    let mut s = Studio::triangle().unwrap();
    command(&mut s, "SW0", "enable");
    set(&mut s, "SW0", &["duplex half"]);
    assert!(
        s.net
            .run_bounded(std::time::Duration::from_millis(100), 500)
    );
    send(&mut s, 0, 1400);
    while !s.net.physical_link(NodeId(0), 0).unwrap().directions[0].is_busy() {
        assert!(s.net.step().is_some());
    }
    send(&mut s, 1, 1400);
    set(&mut s, "SW0", &["duplex full"]);
    assert!(s.net.run_bounded(std::time::Duration::from_millis(5), 500));
    let l = s.net.physical_link(NodeId(0), 0).unwrap();
    assert!(!l.half);
    assert!(
        l.directions
            .iter()
            .all(|d| !d.is_busy() && d.queue_len() == 0)
    );
}

#[test]
fn hub_contends_repeats_and_replays_without_learning() {
    let mut doc = sund_app::demo_spec();
    doc.nodes[1].kind = "hub".into();
    doc.nodes[1].model = Some(sund_topology::ModelSpec::Profile { id: 30 });
    let mut third = doc.nodes[0].clone();
    third.name = "Analyzer".into();
    third.config.clear();
    doc.nodes.push(third);
    let mut arm = doc.links[0].clone();
    arm.a.node = "Analyzer".into();
    arm.b.port = "Fa0/3".into();
    doc.links.push(arm);
    let mut trials = vec![];
    for bytes in [doc.to_json().into_bytes(), doc.to_sbf().unwrap()] {
        let mut s = Studio::open("hub.sund", &bytes).unwrap().0;
        assert!(s.terminal("SW0", "enable", false).is_err());
        assert!(
            s.net
                .links()
                .iter()
                .all(|l| l.half && l.rate == 100_000_000)
        );
        for n in [0, 2, 3] {
            let frame = Frame::new(
                MacAddr([2, 0, 0, 0, 0, 99]),
                MacAddr([2, 0, 0, 0, 0, n]),
                EtherType::Other(0x9000),
                vec![0; 128],
            );
            s.net.transmit_as(NodeId(n as u32), 0, frame);
        }
        assert!(s.net.run_bounded(std::time::Duration::from_secs(1), 500));
        assert!(s.net.links().iter().all(|l| l.collisions > 0));
        let rx = s
            .net
            .log()
            .entries()
            .filter(|e| matches!(e.kind, sund_sim::LogKind::FrameRx) && e.node != Some(NodeId(1)))
            .map(|e| (e.node, e.time, e.text.clone()))
            .collect::<Vec<_>>();
        for n in [0, 2, 3] {
            assert_eq!(
                rx.iter()
                    .filter(|(id, _, _)| *id == Some(NodeId(n)))
                    .count(),
                2,
                "{rx:?}"
            );
        }
        trials.push(rx);
        assert!(command(&mut s, "PC0", "ping 192.168.1.2").contains("Lost = 0 (0% loss)"));
    }
    assert_eq!(trials[0], trials[1]);
}

#[test]
fn hub_bursts_serialize_and_invalid_connections_fail() {
    let bytes = include_bytes!("../../../labs/hub.sund");
    let mut s = Studio::open("hub.sund", bytes).unwrap().0;
    assert!(s.grade().unwrap().contains("Score 10/10"));
    for _ in 0..8 {
        for n in 1..=3 {
            send(&mut s, n, 200);
        }
    }
    assert!(s.net.run_bounded(std::time::Duration::from_secs(1), 2000));
    for id in 1..=3 {
        let received = s
            .net
            .log()
            .entries()
            .filter(|e| {
                e.node == Some(NodeId(id))
                    && matches!(e.kind, sund_sim::LogKind::FrameRx)
                    && e.text.contains("0x9000")
            })
            .count();
        assert_eq!(received, 16);
    }
    let mut bad = s.doc.clone();
    bad.nodes[1].kind = "hub".into();
    bad.nodes[1].config.clear();
    bad.links[0].a.port = "Fa0/1".into();
    assert!(Studio::new(bad).is_err());
    let mut bad = s.doc.clone();
    bad.nodes[0].config.push("hostname Managed".into());
    assert!(Studio::new(bad).is_err());
}
