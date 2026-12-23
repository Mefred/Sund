use std::time::Duration;
use sund_app::Studio;
use sund_core::NodeId;
use sund_devices::Switch;
use sund_packet::discovery::Protocol;
fn command(s: &mut Studio, name: &str, c: &str) -> String {
    let lines = s.terminal(name, c, false).unwrap().output;
    assert!(
        !lines.last().unwrap().starts_with('%'),
        "{name} {c}: {lines:?}"
    );
    lines.join("\n")
}
fn tick(s: &mut Studio, n: u64) {
    assert!(s.net.run_bounded(Duration::from_secs(n), 10000))
}
fn neighbors(s: &Studio) -> Vec<Protocol> {
    s.net
        .device_as::<Switch>(NodeId(1))
        .unwrap()
        .discovery
        .neighbors
        .keys()
        .map(|(p, _)| *p)
        .collect()
}
#[test]
fn advertisements_create_refresh_expire_and_replay() {
    let mut s = Studio::relay_lab().unwrap();
    for name in ["SW0", "R0", "R1"] {
        for c in ["enable", "conf t", "cdp run", "lldp run", "end"] {
            command(&mut s, name, c);
        }
    }
    for bytes in [s.doc.to_sbf().unwrap(), s.doc.to_json().into_bytes()] {
        let mut s = Studio::open("discovery.sund", &bytes).unwrap().0;
        assert!(neighbors(&s).is_empty());
        tick(&mut s, 205);
        assert_eq!(neighbors(&s), Protocol::ALL);
        command(&mut s, "SW0", "enable");
        for proto in ["cdp", "lldp"] {
            let r = command(&mut s, "SW0", &format!("show {proto} neighbors detail"));
            assert!(
                r.contains("R0 GigabitEthernet0/1") && r.contains("GigabitEthernet0/0 Router"),
                "{r}"
            );
            assert!(s.net.log().entries().any(|e| {
                e.text
                    .contains(&format!("{} R0 port", proto.to_uppercase()))
            }));
        }
        for c in [
            "enable",
            "conf t",
            "int gi0/0",
            "no lldp transmit",
            "no cdp enable",
            "end",
        ] {
            command(&mut s, "R0", c);
        }
        tick(&mut s, 125);
        assert_eq!(neighbors(&s), [Protocol::Cdp]);
        tick(&mut s, 65);
        assert!(neighbors(&s).is_empty());
        for c in ["conf t", "int gi0/0", "lldp transmit", "cdp enable", "end"] {
            command(&mut s, "R0", c);
        }
        tick(&mut s, 61);
        assert_eq!(neighbors(&s), Protocol::ALL);
        s.net.disconnect(NodeId(2), 0).unwrap();
        assert!(neighbors(&s).is_empty());
    }
}
