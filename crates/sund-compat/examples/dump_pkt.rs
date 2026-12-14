//! Development helper: decrypt a Packet Tracer save and print its XML.
//!
//! Usage:
//!   cargo run -q -p sund-compat --example dump_pkt -- <file.pkt>
//!
//! This exists to validate the reverse-engineered container transform
//! against real Packet Tracer saves during compatibility work. It is not
//! part of the import path (use `sund inspect` / `sund import` for that) and
//! does not bypass any Packet Tracer licensing or assessment controls.

use std::path::Path;

fn main() {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: dump_pkt <file.pkt>");
        std::process::exit(2);
    };
    let bytes = match std::fs::read(Path::new(&path)) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("{path}: read failed: {e}");
            std::process::exit(1);
        }
    };
    let decoded = match sund_compat::pkt::decode(&bytes) {
        Ok(decoded) => decoded,
        Err(e) => {
            eprintln!("{path}: decode failed: {e}");
            std::process::exit(1);
        }
    };
    println!("{}", decoded.xml);
}
