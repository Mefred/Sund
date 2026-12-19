//! Bounded stdin harness for mutation fuzzers. Exercise only the binary decoder.
use std::io::{self, Read};
use sund_topology::sbf;
fn main() {
    let mut bytes = Vec::new();
    io::stdin()
        .take(16 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    if let Ok(doc) = sbf::decode(&bytes) {
        // Noncanonical inputs can exceed the canonical encoder budget.
        if let Ok(encoded) = doc.to_sbf() {
            assert_eq!(sbf::decode(&encoded).unwrap(), doc);
        }
    }
}
