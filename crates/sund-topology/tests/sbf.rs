use sund_topology::*;
fn generated(seed: u32) -> TopologySpec {
    let mut state = seed;
    let mut next = || {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        state as i32
    };
    let mut d = TopologySpec::new("🌊");
    for i in 0..seed % 60 {
        let mut n = NodeSpec::new(format!("PC{i}"), "pc");
        if i % 5 == 0 {
            n.config = vec![
                "ipconfig /ip 192.0.2.1 255.255.255.0 /gw 192.0.2.254".into(),
                "ipconfig /dns 192.0.2.53".into(),
            ]
        }
        if i % 7 != 1 {
            d.positions.insert(n.name.clone(), (next(), next()));
        }
        if i % 2 == 1 {
            d.links.push(LinkSpec {
                a: Endpoint::new(format!("PC{}", i - 1), "Fa0"),
                b: Endpoint::new(n.name.clone(), "FastEthernet0"),
                bandwidth_bps: Some(u64::MAX),
                latency_us: Some(0),
                queue_capacity_bytes: (i % 3 == 0).then_some(1048576),
            });
        }
        d.nodes.push(n);
    }
    d
}
#[test]
fn deterministic_roundtrips() {
    for seed in 0..150 {
        let d = generated(seed);
        let bytes = d.to_sbf().unwrap();
        let copy = TopologySpec::from_bytes(&bytes).unwrap();
        assert_eq!(d, copy);
        assert_eq!(copy.to_sbf().unwrap(), bytes);
        assert_eq!(TopologySpec::from_bytes(d.to_json().as_bytes()).unwrap(), d);
    }
}
#[test]
fn malformed() {
    let d = generated(29);
    for bytes in [d.to_sbf().unwrap(), sbf::uncompressed(&d).unwrap().0] {
        for i in 0..bytes.len() {
            assert!(sbf::decode(&bytes[..i]).is_err());
        }
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 255;
            let _ = sbf::decode(&bad);
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert!(sbf::decode(&trailing).is_err());
    }
    for data in [
        b"SND\x20".as_slice(),
        b"SND\x10\x80\x00",
        b"SND\x10\xff\xff\xff\xff\xff\xff\xff\xff\xff\x02",
    ] {
        assert!(sbf::decode(data).is_err())
    }
}
#[test]
fn four_pcs() {
    let mut d = TopologySpec::new("");
    for i in 0..4 {
        let name = format!("PC{i}");
        d.positions.insert(name.clone(), (i * 100, 0));
        d.nodes.push(NodeSpec::new(name, "pc"));
    }
    let bytes = d.to_sbf().unwrap();
    assert_eq!(bytes, b"SND\x10\0\x04\0\x04\x01\0\x01\xc8\x01\0\x01\0\0\0");
}

#[test]
fn migrate_legacy_json_to_binary() {
    let mut legacy = generated(13);
    legacy.format_version = 0;
    let migrated = TopologySpec::from_bytes(legacy.to_json().as_bytes()).unwrap();
    assert_eq!(migrated.format_version, 1);
    assert_eq!(
        TopologySpec::from_bytes(&migrated.to_sbf().unwrap()).unwrap(),
        migrated
    );
    legacy.format_version = 2;
    assert!(TopologySpec::from_json(&legacy.to_json()).is_err());
}

#[test]
fn mixed_runs_and_grid_export() {
    let mut d = TopologySpec::new("");
    for i in 0..4 {
        for (kind, name) in [("pc", "PC"), ("switch", "SW"), ("router", "R")] {
            d.nodes.push(NodeSpec::new(format!("{name}{i}"), kind));
        }
    }
    let raw = sbf::uncompressed(&d).unwrap().0;
    let bytes = d.to_sbf().unwrap();
    assert_eq!(bytes[3] & 4, 4);
    assert!(bytes.len() < raw.len());
    assert_eq!(sbf::decode(&bytes).unwrap(), d);
    for n in 0..bytes.len() {
        assert!(sbf::decode(&bytes[..n]).is_err());
    }
    d.positions.insert("PC0".into(), (-10, 29));
    d.positions.insert("R0".into(), (i32::MIN, i32::MAX));
    d.quantize_positions(20.try_into().unwrap());
    assert_eq!(d.positions["PC0"], (-20, 20));
    assert_eq!(d.positions["R0"], (-2147483640, 2147483640));
    assert_eq!(sbf::decode(&d.to_sbf().unwrap()).unwrap(), d);
}

#[test]
fn reject_unsupported_hardware() {
    for kind in ["l3-switch", "access-point", "server"] {
        let mut d = TopologySpec::new("invalid");
        d.nodes.push(NodeSpec::new("A", kind));
        assert!(d.build().is_err());
    }
    let d = TopologySpec::new("invalid").with_node(NodeSpec {
        model: Some(ModelSpec::Switch2960 {
            fast_ports: u16::MAX,
            gig_uplinks: 2,
        }),
        ..NodeSpec::new("S", "switch")
    });
    assert!(d.build().is_err());
    assert!(d.to_sbf().is_err());
}
#[test]
fn mutate_columns_and_activities() {
    let d = TopologySpec::from_json(include_str!("../../../labs/triangle.sund")).unwrap();
    let mut mixed = TopologySpec::new("");
    for i in 0..7 {
        mixed.nodes.push(NodeSpec::new(format!("SW{i}"), "switch"));
        mixed.nodes.push(NodeSpec::new(format!("PC{i}"), "pc"));
    }
    let mut seed = 771u32;
    for buf in [
        sbf::uncompressed(&d).unwrap().0,
        d.to_sbf().unwrap(),
        mixed.to_sbf().unwrap(),
    ] {
        for _ in 0..1024 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let mut bytes = buf.clone();
            let at = seed as usize % bytes.len();
            bytes[at] ^= 1 << (seed >> 29);
            if let Ok(doc) = sbf::decode(&bytes) {
                if let Ok(canonical) = doc.to_sbf() {
                    assert_eq!(sbf::decode(&canonical).unwrap(), doc);
                }
            }
        }
    }
}

#[test]
fn link_queue_extension_is_sparse_ordered_and_bounded() {
    let mut doc = generated(2);
    doc.links[0].latency_us = None;
    doc.links[0].bandwidth_bps = None;
    let mut raw = sbf::uncompressed(&doc).unwrap().0;
    assert_eq!(raw.pop(), Some(0));
    doc.links[0].queue_capacity_bytes = Some(0);
    let mut valid = raw.clone();
    valid.extend([4, 0, 0]);
    assert_eq!(sbf::decode(&valid).unwrap(), doc);
    for suffix in [
        &[4, 0, 4, 1, 0][..],
        &[8, 0, 0],
        &[4, 0, 1, 1, 0],
        &[4, 128],
    ] {
        let mut bad = raw.clone();
        bad.extend(suffix);
        assert!(sbf::decode(&bad).is_err());
    }
}
