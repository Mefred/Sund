//! Time to first bidirectional data path, measured before any ICMP probes.
use std::time::Instant;
use sund_app::Studio;
use sund_core::NodeId;
use sund_devices::{Router, Switch};

fn main() {
    for (lab, bytes) in [
        (
            "bundle",
            include_bytes!("../../../labs/bundle.sund").as_slice(),
        ),
        ("pagp", include_bytes!("../../../labs/pagp.sund").as_slice()),
        (
            "multipoint",
            include_bytes!("../../../labs/multipoint.sund").as_slice(),
        ),
        (
            "broadcast",
            include_bytes!("../../../labs/broadcast.sund").as_slice(),
        ),
        ("ospf", include_bytes!("../../../labs/ospf.sund").as_slice()),
        ("rip", include_bytes!("../../../labs/rip.sund").as_slice()),
    ] {
        let mut studio = Studio::open("lab.sund", bytes).unwrap().0;
        let member = if lab == "pagp" {
            "channel-group 1 mode desirable"
        } else {
            "channel-group 1 mode active"
        };
        let bundle = matches!(lab, "bundle" | "pagp");
        for (i, node) in studio.doc.nodes.iter_mut().enumerate() {
            match (lab, i) {
                ("bundle" | "pagp", 0) => node.config.extend(
                    [
                        "interface Fa0/1",
                        member,
                        "exit",
                        "interface Fa0/2",
                        member,
                        "exit",
                    ]
                    .map(String::from),
                ),
                ("ospf" | "multipoint", 0..=2) | ("broadcast", 0..=2 | 6) => {
                    node.config.extend(
                        [
                            "router ospf 1",
                            "network 0.0.0.0 255.255.255.255 area 0",
                            "exit",
                        ]
                        .map(String::from),
                    );
                    if lab == "broadcast" {
                        node.config.extend(
                            [
                                if i == 0 {
                                    "interface Gi0/1"
                                } else {
                                    "interface Gi0/0"
                                },
                                "ip ospf network broadcast",
                                match i {
                                    1 => "ip ospf priority 100",
                                    6 => "ip ospf priority 50",
                                    _ => "ip ospf priority 0",
                                },
                                "ip ospf hello-interval 2",
                                "ip ospf dead-interval 8",
                                "exit",
                            ]
                            .map(String::from),
                        );
                    }
                    if lab == "multipoint" {
                        node.config.extend(
                            [
                                if i == 0 {
                                    "interface Gi0/1"
                                } else {
                                    "interface Gi0/0"
                                },
                                "ip ospf network point-to-multipoint",
                                "exit",
                            ]
                            .map(String::from),
                        );
                    }
                }
                ("rip", 0..=2) => node.config.extend(
                    [
                        "router rip",
                        "version 2",
                        "network 10.0.0.0",
                        "network 192.0.2.0",
                        "exit",
                    ]
                    .map(String::from),
                ),
                _ => {}
            }
        }
        let raw = sund_topology::sbf::uncompressed(&studio.doc).unwrap();
        let sbf = studio.doc.to_sbf().unwrap();
        let mut samples = vec![];
        let mut reference = None;
        for _ in 0..21 {
            let mut s = Studio::open("lab.sbf", &sbf).unwrap().0;
            let start = Instant::now();
            loop {
                let ready = if bundle {
                    (0..2).all(|i| {
                        let k = &s.net.device_as::<Switch>(NodeId(i)).unwrap().kernel;
                        (0..2).all(|j| k.channels.logical(j) == Some(0)) && k.tree.forwarding(0)
                    })
                } else {
                    [(0, "10.2.0.10"), (2, "10.1.0.10")]
                        .iter()
                        .all(|&(i, dst)| {
                            s.net
                                .device_as::<Router>(NodeId(i))
                                .unwrap()
                                .stack
                                .lookup_route(dst.parse().unwrap())
                                .is_some()
                        })
                };
                if ready {
                    break;
                }
                assert!(s.net.stats().events_processed < 5000);
                s.net.step().unwrap();
            }
            samples.push(start.elapsed());
            let sample = (s.net.now().as_duration(), s.net.stats().events_processed);
            assert_eq!(*reference.get_or_insert(sample), sample);
            let ping = if bundle {
                "ping 192.0.2.2"
            } else {
                "ping 10.2.0.10"
            };
            assert!(
                s.terminal("PC0", ping, false)
                    .unwrap()
                    .output
                    .last()
                    .unwrap()
                    .contains("(0% loss)")
            );
        }
        samples.sort();
        println!(
            "{lab} JSON {} raw {} {:?} SBF {} ready {:?} median {:?}",
            studio.doc.to_json().len(),
            raw.0.len(),
            raw.1,
            sbf.len(),
            reference.unwrap(),
            samples[10]
        );
    }
}
