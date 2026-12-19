//! Compare production output against v1's original run bytes with optional zlib.
use std::io::Write;
use sund_topology::{NodeSpec, TopologySpec, sbf};
fn main() {
    println!("case,raw,legacy_best,adaptive,grid20,flags");
    for n in [3, 12, 75, 300, 3000] {
        let mut d = TopologySpec::new("");
        for i in 0..n {
            let (kind, prefix) = [("pc", "PC"), ("switch", "SW"), ("router", "R")][i % 3];
            d.nodes
                .push(NodeSpec::new(format!("{prefix}{}", i / 3), kind));
        }
        report(&format!("mixed-{n}"), d);
    }
    report(
        "triangle",
        TopologySpec::from_json(include_str!("../../../labs/triangle.sund")).unwrap(),
    );
    for n in [1000, 10000] {
        let bytes = std::fs::read(format!("target/sizes/{n}-jitter.json"))
            .expect("Run benchmarks/sbf.py first");
        report(
            &format!("jitter-{n}"),
            TopologySpec::from_bytes(&bytes).unwrap(),
        );
    }
}
fn report(name: &str, mut d: TopologySpec) {
    let raw = sbf::uncompressed(&d).unwrap().0;
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&raw[4..]).unwrap();
    let legacy = raw.len().min(4 + z.finish().unwrap().len());
    let bytes = d.to_sbf().unwrap();
    assert!(bytes.len() <= legacy);
    assert_eq!(TopologySpec::from_bytes(&bytes).unwrap(), d);
    d.quantize_positions(20.try_into().unwrap());
    println!(
        "{name},{},{legacy},{},{},{}",
        raw.len(),
        bytes.len(),
        d.to_sbf().unwrap().len(),
        bytes[3] & 15
    );
}
