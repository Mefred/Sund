//! Measure cold-cache graded gateway labs. Time includes the grading fork.
use std::time::Instant;
use sund_app::Studio;

fn report(name: &str, s: &Studio) {
    let binary = s.doc.to_sbf().unwrap();
    let raw = sund_topology::sbf::uncompressed(&s.doc).unwrap();
    let mut samples = vec![];
    for _ in 0..21 {
        let mut trial = Studio::open("lab.sbf", &binary).unwrap().0;
        let start = Instant::now();
        let result = trial.grade().unwrap();
        samples.push(start.elapsed());
        assert!(result.contains("Score 10/10"), "{result}");
    }
    samples.sort();
    println!(
        "{name} JSON {} raw {} {:?} SBF {} median {:?}",
        s.doc.to_json().len(),
        raw.0.len(),
        raw.1,
        binary.len(),
        samples[10]
    );
}
fn main() {
    let mut s = Studio::open("svi.sund", include_bytes!("../../../labs/svi.sund"))
        .unwrap()
        .0;
    for c in [
        "enable",
        "conf t",
        "ip routing",
        "int vlan 10",
        "ip address 10.1.0.1 255.255.255.0",
        "no shutdown",
        "exit",
        "int vlan 20",
        "ip address 10.2.0.1 255.255.255.0",
        "no shutdown",
        "end",
    ] {
        s.terminal("SW0", c, false).unwrap();
    }
    report("SVI", &s);
    let mut s = Studio::open("ipv6.sund", include_bytes!("../../../labs/ipv6.sund"))
        .unwrap()
        .0;
    for (r, route) in [
        ("R0", "ipv6 route 2001:db8:2::/64 2001:db8:12::2"),
        ("R1", "ipv6 route ::/0 2001:db8:12::1"),
    ] {
        for c in ["enable", "conf t", "ipv6 unicast-routing", route, "end"] {
            s.terminal(r, c, false).unwrap();
        }
    }
    report("IPv6", &s);
    s.terminal("PC0", "ipconfig /auto6", false).unwrap();
    report("SLAAC", &s);
    let mut s = Studio::open("dhcp6.sund", include_bytes!("../../../labs/dhcp6.sund"))
        .unwrap()
        .0;
    for c in [
        "enable",
        "conf t",
        "ipv6 dhcp pool LAN",
        "address prefix 2001:db8:1::/64",
        "exit",
        "int gi0/0",
        "ipv6 dhcp server LAN",
        "end",
    ] {
        s.terminal("R0", c, false).unwrap();
    }
    s.terminal("PC0", "ipconfig /dhcp6", false).unwrap();
    report("DHCPv6", &s);
    let mut s = Studio::open("nat.sund", include_bytes!("../../../labs/nat.sund"))
        .unwrap()
        .0;
    for c in [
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
        "ip nat inside source static 10.1.0.10 198.51.100.20",
        "end",
    ] {
        s.terminal("R0", c, false).unwrap();
    }
    report("NAT", &s);
}
