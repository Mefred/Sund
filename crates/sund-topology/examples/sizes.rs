//! Generate connected access networks and time the production codec.
use std::{fs, time::Instant};
use sund_topology::{sbf, *};
fn campus(n: usize) -> TopologySpec {
    let mut d = TopologySpec::new("Campus");
    let switches = if n == 2 { 0 } else { n.div_ceil(25) };
    for i in 0..switches {
        let mut sw = NodeSpec::new(format!("SW{i}"), "switch");
        sw.model = Some(ModelSpec::Switch2960 {
            fast_ports: 24,
            gig_uplinks: 2,
        });
        d.positions.insert(
            sw.name.clone(),
            ((i % 20) as i32 * 720, (i / 20) as i32 * 500),
        );
        d.nodes.push(sw);
        if i > 0 {
            d.links.push(LinkSpec {
                a: Endpoint::new(format!("SW{}", i - 1), "GigabitEthernet0/2"),
                b: Endpoint::new(format!("SW{i}"), "GigabitEthernet0/1"),
                bandwidth_bps: None,
                latency_us: None,
                queue_capacity_bytes: None,
            });
        }
    }
    for i in 0..n - switches {
        let mut pc = NodeSpec::new(format!("PC{i}"), "pc");
        let group = i / 24;
        let ip = i % 250 + 1;
        pc.config
            .push(format!("ipconfig /ip 10.0.{}.{ip} 255.255.255.0", i / 250));
        d.positions.insert(
            pc.name.clone(),
            (
                ((group % 20) * 720 + i % 6 * 100) as i32,
                ((group / 20) * 500 + (i % 24 / 6 + 1) * 90) as i32,
            ),
        );
        if switches > 0 || i > 0 {
            let dest = if switches > 0 {
                Endpoint::new(
                    format!("SW{group}"),
                    format!("FastEthernet0/{}", i % 24 + 1),
                )
            } else {
                Endpoint::new("PC0", "FastEthernet0")
            };
            d.links.push(LinkSpec {
                a: Endpoint::new(pc.name.clone(), "FastEthernet0"),
                b: dest,
                bandwidth_bps: None,
                latency_us: None,
                queue_capacity_bytes: None,
            });
        }
        d.nodes.push(pc);
    }
    d
}
fn main() {
    fs::create_dir_all("target/sizes").unwrap();
    for (n, jitter) in [2usize, 5, 10, 25, 100, 1000, 10000]
        .into_iter()
        .map(|n| (n, false))
        .chain([(1000, true), (10000, true)])
    {
        let mut d = campus(n);
        let n = if jitter {
            let mut state = 13u32;
            let mut offset = || {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                ((state >> 16) % 119) as i32 - 59
            };
            for node in &d.nodes {
                let (x, y) = d.positions.get_mut(&node.name).unwrap();
                *x += offset();
                *y += offset();
            }
            format!("{n}-jitter")
        } else {
            n.to_string()
        };
        let (raw, s) = sbf::uncompressed(&d).unwrap();
        let mut bytes = vec![];
        let times = |f: &mut dyn FnMut()| {
            let mut samples = vec![];
            for _ in 0..7 {
                let t = Instant::now();
                f();
                samples.push(t.elapsed().as_nanos());
            }
            samples.sort();
            samples[3] / 1000
        };
        let enc = times(&mut || bytes = d.to_sbf().unwrap());
        let dec = times(&mut || {
            std::hint::black_box(TopologySpec::from_bytes(&bytes).unwrap());
        });
        assert_eq!(TopologySpec::from_bytes(&bytes).unwrap(), d);
        let path = format!("target/sizes/{n}");
        fs::write(format!("{path}.json"), d.to_json()).unwrap();
        fs::write(format!("{path}.raw"), raw).unwrap();
        fs::write(format!("{path}.sbf"), bytes).unwrap();
        println!(
            "{n},{},{},{},{},{},{enc},{dec}",
            s.header, s.devices, s.positions, s.configuration, s.links
        );
    }
}
