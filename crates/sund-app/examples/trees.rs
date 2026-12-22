//! Independent triangle labs keep control plane diameter fixed as load grows.
use std::{
    hint::black_box,
    time::{Duration, Instant},
};
use sund_app::Studio;
use sund_topology::{Endpoint, LinkSpec, NodeSpec, TopologySpec};
fn main() {
    let base = Studio::triangle().unwrap();
    let raw = sund_topology::sbf::uncompressed(&base.doc).unwrap();
    println!(
        "triangle JSON {} raw {} {:?} SBF {}",
        base.doc.to_json().len(),
        raw.0.len(),
        raw.1,
        base.doc.to_sbf().unwrap().len()
    );
    for count in [1, 100, 1000] {
        let mut d = TopologySpec::new("Tree benchmark");
        for i in 0..count {
            let name = |j| format!("SW{}", i * 3 + j);
            for j in 0..3 {
                d.nodes.push(NodeSpec::new(name(j), "switch"));
                d.links.push(LinkSpec {
                    a: Endpoint::new(name(j), "Fa0/1"),
                    b: Endpoint::new(name((j + 1) % 3), "Fa0/2"),
                    bandwidth_bps: None,
                    latency_us: None,
                    queue_capacity_bytes: None,
                });
            }
        }
        let mut samples = vec![];
        for _ in 0..3 {
            let mut net = d.build().unwrap();
            let t = Instant::now();
            assert!(net.run_bounded(Duration::from_secs(35), count * 1000));
            let elapsed = t.elapsed();
            let mut blocked = 0;
            for (id, _) in net.devices() {
                let s = net.device_as::<sund_devices::Switch>(id).unwrap();
                blocked += s
                    .kernel
                    .tree
                    .ports
                    .values()
                    .filter(|p| p.role == sund_devices::stp::Role::Alternate)
                    .count();
            }
            assert_eq!(blocked, count);
            samples.push((elapsed, net.stats().events_processed));
            black_box(net);
        }
        samples.sort();
        println!(
            "{count} triangles, 35 virtual seconds, median {:?}, {} events",
            samples[1].0, samples[1].1
        );
    }
}
