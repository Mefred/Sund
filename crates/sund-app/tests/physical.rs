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
        assert_eq!(l.directions.iter().filter(|d| d.is_busy()).count(), 1);
        assert_eq!(l.directions.iter().map(|d| d.queue_len()).sum::<usize>(), 1);
        assert!(r.net.run_bounded(std::time::Duration::from_millis(30), 500));
        let l = r.net.physical_link(NodeId(0), 0).unwrap();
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
