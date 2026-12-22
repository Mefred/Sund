use sund_app::Studio;
use sund_core::NodeId;
use sund_devices::{Switch, SwitchKernel};
use sund_packet::{EtherType, Frame, MacAddr};
fn command(s: &mut Studio, line: &str) -> String {
    let rows = s.terminal("SW0", line, false).unwrap().output;
    assert!(!rows.last().unwrap().starts_with('%'), "{line}: {rows:?}");
    rows.join("\n")
}
fn config(s: &mut Studio, lines: &[&str]) {
    command(s, "conf t");
    for l in lines {
        command(s, l);
    }
    command(s, "end");
}
fn lab() -> Studio {
    let mut d = Studio::triangle().unwrap().doc;
    let mut uplink = d.links[0].clone();
    uplink.a.port = "Fa0/4".into();
    d.links.retain(|l| l.a.node.starts_with("PC"));
    for (i, l) in d.links.iter_mut().enumerate() {
        l.b.node = "SW0".into();
        l.b.port = format!("Fa0/{}", i + 1);
    }
    d.links.push(uplink);
    let mut s = Studio::new(d).unwrap();
    command(&mut s, "enable");
    s
}
fn sw(s: &Studio) -> &SwitchKernel {
    &s.net.device_as::<Switch>(NodeId(0)).unwrap().kernel
}
fn run(s: &mut Studio, t: u64) {
    assert!(s.net.run_bounded(std::time::Duration::from_secs(t), 10000))
}
fn mac(n: u8) -> MacAddr {
    MacAddr([2, 0, 0, 0, 0, n])
}
fn send(s: &mut Studio, pc: u32, n: u8, dst: MacAddr) {
    s.net.transmit_as(
        NodeId(pc + 3),
        0,
        Frame::new(dst, mac(n), EtherType::Other(0x9000), vec![0; 64]),
    );
    run(s, 1);
}
const ALL: MacAddr = MacAddr([255; 6]);
#[test]
fn sticky_static_protect_and_replay() {
    let mut s = lab();
    config(
        &mut s,
        &[
            "int fa0/1",
            "switchport port-security",
            "switchport port-security maximum 2",
            "switchport port-security violation protect",
            "switchport port-security mac-address 0200.0000.0001",
            "switchport port-security mac-address sticky",
        ],
    );
    send(&mut s, 0, 2, ALL);
    send(&mut s, 0, 3, ALL);
    let show = command(&mut s, "show port-security address");
    assert!(show.contains("Sticky") && show.contains("Static"), "{show}");
    let snapshot = s.snapshot();
    for bytes in [snapshot.to_sbf().unwrap(), snapshot.to_json().into_bytes()] {
        let mut r = Studio::open("secure.sund", &bytes).unwrap().0;
        for c in ["enable", "copy run start", "reload", "enable"] {
            command(&mut r, c);
        }
        send(&mut r, 0, 3, ALL);
        send(&mut r, 1, 2, ALL);
        let k = sw(&r);
        let sec = k.ports[0].security.as_ref().unwrap();
        assert_eq!(sec.violations, 0);
        assert!(k.ports[0].is_forwarding());
        assert_eq!(k.mac_table[&(1, mac(2))].port, 0);
        assert_eq!(k.mac_table[&(1, mac(1))].entry_type, "SECURE");
        assert!(!k.mac_table.contains_key(&(1, mac(3))));
    }
}
#[test]
fn secure_absolute_and_inactivity_timers() {
    for kind in ["absolute", "inactivity"] {
        let mut s = lab();
        config(
            &mut s,
            &[
                "int fa0/1",
                "switchport port-security",
                "switchport port-security aging time 1",
                &format!("switchport port-security aging type {kind}"),
            ],
        );
        send(&mut s, 0, 1, ALL);
        run(&mut s, 39);
        send(&mut s, 0, 1, ALL);
        run(&mut s, 21);
        assert_eq!(
            sw(&s).mac_table.contains_key(&(1, mac(1))),
            kind == "inactivity"
        );
        run(&mut s, 40);
        assert!(!sw(&s).mac_table.contains_key(&(1, mac(1))));
        send(&mut s, 0, 2, ALL);
        assert!(sw(&s).mac_table.contains_key(&(1, mac(2))));
    }
}
#[test]
fn static_entry_blocks_moves_and_does_not_flood_when_down() {
    let mut s = lab();
    let add = "mac address-table static 0200.0000.0001 vlan 1 interface Fa0/1";
    config(&mut s, &[add]);
    send(&mut s, 1, 1, ALL);
    assert_eq!(sw(&s).mac_table[&(1, mac(1))].port, 0);
    config(&mut s, &["int fa0/1", "shutdown"]);
    send(&mut s, 1, 2, mac(1));
    run(&mut s, 320);
    assert_eq!(sw(&s).mac_table[&(1, mac(1))].entry_type, "STATIC");
    config(&mut s, &[&format!("no {add}")]);
    send(&mut s, 1, 1, ALL);
    assert_eq!(sw(&s).mac_table[&(1, mac(1))].port, 1);
    config(&mut s, &["int fa0/1", "no shutdown"]);
    send(&mut s, 0, 1, ALL);
    assert_eq!(sw(&s).mac_table[&(1, mac(1))].port, 0);
}
