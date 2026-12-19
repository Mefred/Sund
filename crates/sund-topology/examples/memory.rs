//! Linux process RSS growth while building a network from an already decoded lab.
use std::{fs, hint::black_box, time::Instant};
use sund_topology::TopologySpec;
fn rss() -> usize {
    let s = fs::read_to_string("/proc/self/status").unwrap();
    s.lines()
        .find(|l| l.starts_with("VmRSS:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<usize>()
        .unwrap()
        * 1024
}
fn main() {
    let bytes = fs::read(std::env::args().nth(1).expect("path to a lab")).unwrap();
    let doc = TopologySpec::from_bytes(&bytes).unwrap();
    let before = rss();
    let t = Instant::now();
    let net = doc.build().unwrap();
    let elapsed = t.elapsed();
    let delta = rss().saturating_sub(before);
    println!(
        "{} devices, build {elapsed:?}, RSS growth {delta} bytes, {} bytes/device",
        doc.nodes.len(),
        delta / doc.nodes.len().max(1)
    );
    black_box((net, doc, bytes));
}
