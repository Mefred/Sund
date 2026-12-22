//! `sund` — headless simulation runner, console, and benchmark harness.

use std::io::{BufRead, Write};
use std::net::Ipv4Addr;
use std::time::Instant;

use sund_devices::Pc;
use sund_ios::Mode;
use sund_ios::session::{CliHost, CliSession};
use sund_sim::Network;
use sund_topology::{Endpoint, LinkSpec, NodeSpec, TopologySpec};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run(args);
    std::process::exit(code);
}

fn run(args: Vec<String>) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("demo") => match args.get(1).map(|s| s.as_str()) {
            Some("two-pcs") => demo_two_pcs(),
            Some("two-subnets") => demo_two_subnets(),
            Some(other) => {
                eprintln!("unknown demo '{other}' (available: two-pcs, two-subnets)");
                2
            }
            None => {
                eprintln!("usage: sund demo <two-pcs|two-subnets>");
                2
            }
        },
        Some("grade") => {
            let [_, input] = args.as_slice() else {
                eprintln!("usage: sund grade LAB");
                return 2;
            };
            let grade = || -> Result<String, String> {
                let bytes = std::fs::read(input).map_err(|e| e.to_string())?;
                let mut doc = TopologySpec::from_bytes(&bytes).map_err(|e| e.to_string())?;
                let net = doc.build().map_err(|e| e.to_string())?;
                doc.activity
                    .as_mut()
                    .ok_or("No activity attached")?
                    .grade(&net)
                    .map_err(str::to_owned)
            };
            match grade() {
                Ok(msg) => {
                    println!("{msg}");
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Some("convert") => {
            let [_, input, output, options @ ..] = args.as_slice() else {
                eprintln!("usage: sund convert input.sund output.sbf [--grid STEP]");
                return 2;
            };
            let convert = || -> Result<(), String> {
                let raw = std::fs::read(input).map_err(|e| e.to_string())?;
                let mut doc = TopologySpec::from_bytes(&raw).map_err(|e| e.to_string())?;
                match options {
                    [] => {}
                    [flag, value] if flag == "--grid" => doc.quantize_positions(
                        value
                            .parse()
                            .map_err(|_| "Grid spacing must be 1 through 65535")?,
                    ),
                    _ => return Err("Expected --grid STEP for lossy coordinate export".into()),
                }
                let data = doc.file_bytes(output).map_err(|e| e.to_string())?;
                std::fs::write(output, data).map_err(|e| e.to_string())
            };
            if let Err(e) = convert() {
                eprintln!("{e}");
                return 1;
            }
            0
        }
        Some("run") => match args.get(1) {
            Some(path) => run_file(path),
            None => {
                eprintln!("usage: sund run <file.sund>");
                2
            }
        },
        Some("ping") => cmd_ping(&args[1..]),
        Some("dhcp") => cmd_dhcp(&args[1..]),
        Some("nslookup") => cmd_nslookup(&args[1..]),
        Some("console") => cmd_console(&args[1..]),
        Some("bench") => cmd_bench(args.get(1).map(|s| s.as_str())),
        Some("inspect") => match args.get(1) {
            Some(path) => cmd_inspect(path),
            None => {
                eprintln!("usage: sund inspect <file.pkt|pka|pkz|ptd>");
                2
            }
        },
        Some("import") => cmd_import(&args[1..]),
        Some("--version") | Some("version") => {
            println!("sund {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => {
            println!("sund — network simulation platform");
            println!();
            println!("USAGE (native inputs accept .sund and .sbf):");
            println!("  sund grade LAB                    Evaluate local objectives");
            println!(
                "  sund convert INPUT OUTPUT [--grid STEP]  Convert JSON/SBF, optional lossy grid"
            );
            println!("  sund demo <two-pcs|two-subnets>   Run a built-in demo scenario");
            println!("  sund run <file.sund>              Load a topology and run to quiescence");
            println!("  sund ping <file.sund> --from NAME --to IP");
            println!("  sund dhcp <file.sund> --from NAME");
            println!("  sund nslookup <file.sund> --from NAME --name HOST [--server IP]");
            println!("  sund console <file.sund> <device> Open a device console");
            println!("  sund bench [scheduler|network]    Run benchmarks");
            println!("  sund inspect <file.pkt>           Inspect a Packet Tracer file");
            println!("  sund import <file.pkt> <out.sund> Import a supported PT topology");
            0
        }
    }
}

// ----------------------------------------------------------------------
// Demo scenarios
// ----------------------------------------------------------------------

fn two_pcs_spec() -> TopologySpec {
    TopologySpec::new("two-pcs")
        .with_node(NodeSpec {
            name: "PC0".into(),
            kind: "pc".into(),
            model: None,
            config: vec!["ipconfig /ip 192.168.1.1 255.255.255.0".into()],
        })
        .with_node(NodeSpec {
            name: "SW0".into(),
            kind: "switch".into(),
            model: Some(sund_topology::ModelSpec::Switch2960 {
                fast_ports: 8,
                gig_uplinks: 1,
            }),
            config: vec![],
        })
        .with_node(NodeSpec {
            name: "PC1".into(),
            kind: "pc".into(),
            model: None,
            config: vec!["ipconfig /ip 192.168.1.2 255.255.255.0".into()],
        })
        .with_link(LinkSpec {
            a: Endpoint::new("PC0", "Fa0"),
            b: Endpoint::new("SW0", "Fa0/1"),
            bandwidth_bps: None,
            latency_us: None,
            queue_capacity_bytes: None,
        })
        .with_link(LinkSpec {
            a: Endpoint::new("SW0", "Fa0/2"),
            b: Endpoint::new("PC1", "Fa0"),
            bandwidth_bps: None,
            latency_us: None,
            queue_capacity_bytes: None,
        })
}

fn two_subnets_spec() -> TopologySpec {
    TopologySpec::new("two-subnets")
        .with_node(NodeSpec {
            name: "PC0".into(),
            kind: "pc".into(),
            model: None,
            config: vec![
                "ipconfig /ip 192.168.1.10 255.255.255.0".into(),
                "ipconfig /dg 192.168.1.1".into(),
            ],
        })
        .with_node(NodeSpec {
            name: "SW0".into(),
            kind: "switch".into(),
            model: Some(sund_topology::ModelSpec::Switch2960 {
                fast_ports: 8,
                gig_uplinks: 1,
            }),
            config: vec![],
        })
        .with_node(NodeSpec {
            name: "R0".into(),
            kind: "router".into(),
            model: Some(sund_topology::ModelSpec::Router2911 {
                gig_ports: 2,
                serial_ports: 2,
            }),
            config: vec![
                "interface Gig0/0".into(),
                "ip address 192.168.1.1 255.255.255.0".into(),
                "no shutdown".into(),
                "exit".into(),
                "interface Gig0/1".into(),
                "ip address 192.168.2.1 255.255.255.0".into(),
                "no shutdown".into(),
                "exit".into(),
            ],
        })
        .with_node(NodeSpec {
            name: "SW1".into(),
            kind: "switch".into(),
            model: Some(sund_topology::ModelSpec::Switch2960 {
                fast_ports: 8,
                gig_uplinks: 1,
            }),
            config: vec![],
        })
        .with_node(NodeSpec {
            name: "PC1".into(),
            kind: "pc".into(),
            model: None,
            config: vec![
                "ipconfig /ip 192.168.2.10 255.255.255.0".into(),
                "ipconfig /dg 192.168.2.1".into(),
            ],
        })
        .with_link(LinkSpec {
            a: Endpoint::new("PC0", "Fa0"),
            b: Endpoint::new("SW0", "Fa0/1"),
            bandwidth_bps: None,
            latency_us: None,
            queue_capacity_bytes: None,
        })
        .with_link(LinkSpec {
            a: Endpoint::new("SW0", "Fa0/2"),
            b: Endpoint::new("R0", "Gi0/0"),
            bandwidth_bps: None,
            latency_us: None,
            queue_capacity_bytes: None,
        })
        .with_link(LinkSpec {
            a: Endpoint::new("R0", "Gi0/1"),
            b: Endpoint::new("SW1", "Fa0/1"),
            bandwidth_bps: None,
            latency_us: None,
            queue_capacity_bytes: None,
        })
        .with_link(LinkSpec {
            a: Endpoint::new("SW1", "Fa0/2"),
            b: Endpoint::new("PC1", "Fa0"),
            bandwidth_bps: None,
            latency_us: None,
            queue_capacity_bytes: None,
        })
}

fn demo_two_pcs() -> i32 {
    demo(
        "Two PCs through a switch",
        two_pcs_spec(),
        "PC0",
        "192.168.1.1",
        "192.168.1.2",
    )
}

fn demo_two_subnets() -> i32 {
    demo(
        "Two subnets through a router",
        two_subnets_spec(),
        "PC0",
        "192.168.1.10",
        "192.168.2.10",
    )
}

fn demo(title: &str, spec: TopologySpec, from: &str, _from_ip: &str, to: &str) -> i32 {
    println!("=== Sund demo: {title} ===");
    println!();
    let mut net = match spec.build() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("build failed: {e}");
            return 1;
        }
    };
    println!("Devices: {}", net.node_count());
    let dst: Ipv4Addr = to.parse().unwrap();
    let from_id = net.node_by_name(from).unwrap();
    net.act_on_device(from_id, |dev, ctx| {
        if let Some(pc) = dev.as_any_mut().downcast_mut::<Pc>() {
            let _ = pc.ping(ctx, dst);
        }
    });
    let started = Instant::now();
    let settled = net.run_quiescent(1_000_000);
    let elapsed = started.elapsed();
    let outcome = net
        .device_as::<Pc>(from_id)
        .and_then(|pc| pc.stack.last_outcome_for(dst).cloned());
    match outcome {
        Some(o) => {
            let pct = if o.sent == 0 {
                0
            } else {
                o.received * 100 / o.sent
            };
            println!(
                "Ping {from} -> {to}: {}/{} succeeded ({}%)",
                o.received, o.sent, pct
            );
            println!(
                "Round-trip min/avg/max: {}/{:.1}/{:.1} ms",
                o.rtt_min.as_millis(),
                o.rtt_avg.as_secs_f64() * 1000.0,
                o.rtt_max.as_millis()
            );
        }
        None => {
            println!("Ping produced no outcome");
        }
    }
    println!(
        "Simulation: {} events in {} (completed 60s event window: {})",
        net.stats().events_processed,
        format_duration(elapsed),
        settled
    );
    println!("Final virtual time: {}", net.now());
    println!();
    println!("Event log (first 25):");
    for e in net.log().entries().take(25) {
        println!("  {e}");
    }
    0
}

fn format_duration(d: std::time::Duration) -> String {
    if d.as_micros() < 1000 {
        format!("{}us", d.as_micros())
    } else if d.as_millis() < 1000 {
        format!("{}ms", d.as_millis())
    } else {
        format!("{}.{:03}s", d.as_secs(), d.subsec_millis())
    }
}

// ----------------------------------------------------------------------
// File commands
// ----------------------------------------------------------------------

fn run_file(path: &str) -> i32 {
    let text = match std::fs::read(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return 1;
        }
    };
    let spec = match TopologySpec::from_bytes(&text) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("format error: {e}");
            return 1;
        }
    };
    let mut net = match spec.build() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("build error: {e}");
            return 1;
        }
    };
    let started = Instant::now();
    let settled = net.run_bounded(std::time::Duration::from_secs(60), 1_000_000);
    println!(
        "{}: {} devices, {} events processed, final time {}, quiescent: {} ({} wall)",
        spec.name,
        net.node_count(),
        net.stats().events_processed,
        net.now(),
        settled,
        format_duration(started.elapsed())
    );
    0
}

fn cmd_ping(args: &[String]) -> i32 {
    let mut path = None;
    let mut from = None;
    let mut to = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                from = args.get(i + 1).cloned();
                i += 2;
            }
            "--to" => {
                to = args.get(i + 1).cloned();
                i += 2;
            }
            other => {
                if path.is_none() {
                    path = Some(other.to_string());
                }
                i += 1;
            }
        }
    }
    let (Some(path), Some(from), Some(to)) = (path, from, to) else {
        eprintln!("usage: sund ping <file.sund> --from NAME --to IP");
        return 2;
    };
    let Ok(dst) = to.parse::<Ipv4Addr>() else {
        eprintln!("invalid destination address '{to}'");
        return 2;
    };
    let text = match std::fs::read(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return 1;
        }
    };
    let spec = match TopologySpec::from_bytes(&text) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("format error: {e}");
            return 1;
        }
    };
    let mut net = match spec.build() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("build error: {e}");
            return 1;
        }
    };
    if !net.run_bounded(std::time::Duration::from_secs(60), 100_000) {
        eprintln!("Convergence budget exceeded");
        return 1;
    }
    let Some(from_id) = net.node_by_name(&from) else {
        eprintln!("device '{from}' not found");
        return 1;
    };
    // Reuse the CLI ping handler for IOS-style output by driving a
    // session directly against the device.
    struct PingHost<'a> {
        net: &'a mut Network,
        node: sund_core::NodeId,
    }
    impl<'a> CliHost for PingHost<'a> {
        fn network(&mut self) -> &mut Network {
            self.net
        }
        fn node(&mut self) -> sund_core::NodeId {
            self.node
        }
        fn write_line(&mut self, line: &str) {
            println!("{line}");
        }
    }
    let mut host = PingHost {
        net: &mut net,
        node: from_id,
    };
    let mut sess = CliSession::for_device(&mut host);
    sess.execute(&mut host, &format!("ping {dst}"));
    0
}

fn parse_path_and_from(args: &[String]) -> Option<(String, String)> {
    let mut path = None;
    let mut from = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                from = args.get(i + 1).cloned();
                i += 2;
            }
            other => {
                if path.is_none() {
                    path = Some(other.to_string());
                }
                i += 1;
            }
        }
    }
    Some((path?, from?))
}

fn load_topology(path: &str) -> Option<Network> {
    let text = match std::fs::read(path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return None;
        }
    };
    let spec = match TopologySpec::from_bytes(&text) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("format error: {e}");
            return None;
        }
    };
    match spec.build() {
        Ok(mut net) => {
            if net.run_bounded(std::time::Duration::from_secs(60), 100_000) {
                Some(net)
            } else {
                eprintln!("Convergence budget exceeded");
                None
            }
        }
        Err(e) => {
            eprintln!("build error: {e}");
            None
        }
    }
}

fn cmd_dhcp(args: &[String]) -> i32 {
    let Some((path, from)) = parse_path_and_from(args) else {
        eprintln!("usage: sund dhcp <file.sund> --from NAME");
        return 2;
    };
    let Some(mut net) = load_topology(&path) else {
        return 1;
    };
    let Some(node) = net.node_by_name(&from) else {
        eprintln!("device '{from}' not found");
        return 1;
    };
    struct AppHost<'a> {
        net: &'a mut Network,
        node: sund_core::NodeId,
    }
    impl<'a> CliHost for AppHost<'a> {
        fn network(&mut self) -> &mut Network {
            self.net
        }
        fn node(&mut self) -> sund_core::NodeId {
            self.node
        }
        fn write_line(&mut self, line: &str) {
            println!("{line}");
        }
    }
    let mut host = AppHost {
        net: &mut net,
        node,
    };
    match sund_ios::commands::run_dhcp(&mut host) {
        Ok(result) => {
            println!("{}", result.summary());
            if result.error.is_some() { 1 } else { 0 }
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn cmd_nslookup(args: &[String]) -> i32 {
    let mut path = None;
    let mut from = None;
    let mut name = None;
    let mut server = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                from = args.get(i + 1).cloned();
                i += 2;
            }
            "--name" => {
                name = args.get(i + 1).cloned();
                i += 2;
            }
            "--server" => {
                server = args.get(i + 1).and_then(|s| s.parse::<Ipv4Addr>().ok());
                if server.is_none() {
                    eprintln!(
                        "invalid DNS server '{}'",
                        args.get(i + 1).cloned().unwrap_or_default()
                    );
                    return 2;
                }
                i += 2;
            }
            other => {
                if path.is_none() {
                    path = Some(other.to_string());
                } else if name.is_none() {
                    name = Some(other.to_string());
                }
                i += 1;
            }
        }
    }
    let (Some(path), Some(from), Some(name)) = (path, from, name) else {
        eprintln!("usage: sund nslookup <file.sund> --from NAME --name HOST [--server IP]");
        return 2;
    };
    let Some(mut net) = load_topology(&path) else {
        return 1;
    };
    let Some(node) = net.node_by_name(&from) else {
        eprintln!("device '{from}' not found");
        return 1;
    };
    struct AppHost<'a> {
        net: &'a mut Network,
        node: sund_core::NodeId,
    }
    impl<'a> CliHost for AppHost<'a> {
        fn network(&mut self) -> &mut Network {
            self.net
        }
        fn node(&mut self) -> sund_core::NodeId {
            self.node
        }
        fn write_line(&mut self, line: &str) {
            println!("{line}");
        }
    }
    let mut host = AppHost {
        net: &mut net,
        node,
    };
    match sund_ios::commands::run_nslookup(&mut host, &name, server) {
        Ok(result) => {
            if !result.addresses.is_empty() {
                println!("Name:    {}", result.name);
                for address in result.addresses {
                    println!("Address: {address}");
                }
                0
            } else if let Some(error) = result.error {
                eprintln!("{error}");
                1
            } else {
                eprintln!("{} has no A record", result.name);
                1
            }
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

fn cmd_console(args: &[String]) -> i32 {
    let (Some(path), Some(device)) = (args.first(), args.get(1)) else {
        eprintln!("usage: sund console <file.sund> <device>");
        return 2;
    };
    let Some(net) = load_topology(path) else {
        return 1;
    };
    let Some(node) = net.node_by_name(device) else {
        eprintln!("device '{device}' not found");
        return 1;
    };

    struct ConsoleHost {
        net: Network,
        node: sund_core::NodeId,
    }
    impl CliHost for ConsoleHost {
        fn network(&mut self) -> &mut Network {
            &mut self.net
        }
        fn node(&mut self) -> sund_core::NodeId {
            self.node
        }
        fn write_line(&mut self, line: &str) {
            println!("{line}");
        }
    }

    let mut host = ConsoleHost { net, node };
    let mut sess = CliSession::for_device(&mut host);
    println!(
        "Sund console — device '{}'. Type 'exit' to leave, '?' for help.",
        device
    );
    let stdin = std::io::stdin();
    loop {
        let prompt = sess.prompt(&mut host);
        print!("{prompt} ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => break, // EOF
            Ok(_) => {}
            Err(_) => break,
        }
        let trimmed = line.trim_end_matches(['\n', '\r']);
        if trimmed == "exit" || trimmed == "logout" || trimmed == "quit" {
            sess.execute(&mut host, trimmed);
            // If the session says goodbye on an EXEC mode device, stop.
            if matches!(
                sess.mode(),
                Mode::UserExec | Mode::PrivExec | Mode::PcConsole
            ) && (trimmed == "exit" || trimmed == "quit")
            {
                break;
            }
            continue;
        }
        sess.execute(&mut host, trimmed);
    }
    0
}

fn cmd_inspect(path: &str) -> i32 {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {path}: {e}");
            return 1;
        }
    };
    let report = sund_compat::inspect(path, &bytes);
    println!("{report}");
    println!("  leading bytes: {}", report.leading_bytes_hex);
    println!("  ascii prefix : {}", report.ascii_prefix);
    println!(
        "  decrypted    : {}",
        if report.decrypted_xml {
            "yes (XML recovered)"
        } else {
            "no"
        }
    );
    if let Some(root) = &report.xml_root {
        println!("  xml root      : <{root}>");
    }
    if let Some(version) = &report.pt_version {
        println!("  pt version    : {version}");
    }
    if let Some(devices) = report.pt_devices {
        println!(
            "  pt topology   : {} device(s), {} link(s)",
            devices,
            report.pt_links.unwrap_or(0)
        );
    }
    if let Some(diagnostics) = report.import_diagnostics {
        println!("  import notes  : {diagnostics}");
    }
    if report.pt_activity {
        println!("  activity     : assessment data ignored (topology only)");
    }
    println!(
        "  import       : {}",
        if report.import_supported {
            "supported (with diagnostics)"
        } else {
            "not yet supported"
        }
    );
    println!("  note         : {}", report.note);
    0
}

fn cmd_import(args: &[String]) -> i32 {
    let (Some(input), Some(output)) = (args.first(), args.get(1)) else {
        eprintln!("usage: sund import <file.pkt|pka> <out.sund>");
        return 2;
    };
    let bytes = match std::fs::read(input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {input}: {e}");
            return 1;
        }
    };
    let decoded = match sund_compat::pkt::decode(&bytes) {
        Ok(decoded) => decoded,
        Err(e) => {
            eprintln!("cannot decode {input}: {e}");
            return 1;
        }
    };
    let doc = match sund_compat::schema::parse(&decoded.xml) {
        Ok(doc) => doc,
        Err(e) => {
            eprintln!("cannot parse decoded XML: {e}");
            return 1;
        }
    };
    let name = std::path::Path::new(input)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("imported");
    if doc.devices.is_empty() && doc.links.is_empty() {
        eprintln!("{input}: no topology found in decoded XML; refusing to write {output}");
        return 1;
    }
    let plan = sund_compat::import::plan(&doc, name);

    println!(
        "import plan: {} device(s) and {} link(s) represented; {} device(s) and {} link(s) skipped",
        plan.devices_imported, plan.links_imported, plan.devices_skipped, plan.links_skipped
    );
    for diagnostic in &plan.diagnostics {
        println!("  {diagnostic}");
    }
    if let Some(worst) = plan.worst_severity() {
        if worst == sund_compat::Severity::Error {
            eprintln!("import contains errors; refusing to write {output}");
            return 1;
        }
    }
    if plan.devices_imported == 0 && plan.links_imported == 0 {
        eprintln!("no supported topology items found; refusing to write {output}");
        return 1;
    }

    // Validate by building through the normal topology path before writing.
    if let Err(e) = plan.spec.build() {
        eprintln!("imported topology does not build: {e}");
        eprintln!("refusing to write {output}");
        return 1;
    }
    if let Err(e) = std::fs::write(output, plan.spec.to_json()) {
        eprintln!("cannot write {output}: {e}");
        return 1;
    }
    println!("wrote {output}");
    0
}

// ----------------------------------------------------------------------
// Benchmarks
// ----------------------------------------------------------------------

fn cmd_bench(which: Option<&str>) -> i32 {
    match which {
        Some("scheduler") | None => bench_scheduler(),
        Some("network") => bench_network(),
        Some(other) => {
            eprintln!("unknown benchmark '{other}' (available: scheduler, network)");
            2
        }
    }
}

fn bench_scheduler() -> i32 {
    use sund_core::{Scheduler, SimTime};
    let mut sched: Scheduler<u64> = Scheduler::new();
    // 1M events at increasing times, then pop them all.
    let n = 1_000_000u64;
    let started = Instant::now();
    for i in 0..n {
        sched.schedule_at(SimTime::from_nanos(i * 1000), i);
    }
    let push_time = started.elapsed();
    let mut count = 0u64;
    let pop_started = Instant::now();
    while sched.pop().is_some() {
        count += 1;
    }
    let pop_time = pop_started.elapsed();
    println!(
        "scheduler: push {n} events in {} ({:.0} Mpush/s), pop {} in {} ({:.0} Mpop/s)",
        format_duration(push_time),
        n as f64 / push_time.as_secs_f64() / 1e6,
        count,
        format_duration(pop_time),
        count as f64 / pop_time.as_secs_f64() / 1e6
    );
    0
}

fn bench_network() -> i32 {
    // A line of N PCs through N/1 switches passing pings; measures
    // events/sec of the full fabric.
    println!("network benchmark: building 2 PCs + switch topology, 4 pings x 200 rounds");
    let spec = two_pcs_spec();
    let mut net = match spec.build() {
        Ok(n) => n,
        Err(e) => {
            eprintln!("build error: {e}");
            return 1;
        }
    };
    let from = net.node_by_name("PC0").unwrap();
    let dst: Ipv4Addr = "192.168.1.2".parse().unwrap();
    let started = Instant::now();
    let rounds = 200u32;
    let mut total_received = 0u32;
    for _ in 0..rounds {
        net.act_on_device(from, |dev, ctx| {
            if let Some(pc) = dev.as_any_mut().downcast_mut::<Pc>() {
                let _ = pc.ping(ctx, dst);
            }
        });
        net.run_quiescent(1_000_000);
        let o = net
            .device_as::<Pc>(from)
            .and_then(|pc| pc.stack.last_outcome_for(dst).cloned());
        if let Some(o) = o {
            total_received += o.received;
        }
    }
    let elapsed = started.elapsed();
    let events = net.stats().events_processed;
    println!(
        "network: {rounds} rounds ({} pings), {events} total events in {} wall",
        rounds * 4,
        format_duration(elapsed)
    );
    println!(
        "  throughput: {:.0} events/s wall; replies received: {total_received}/{}",
        events as f64 / elapsed.as_secs_f64(),
        rounds * 4
    );
    println!(
        "  final virtual time: {} (speedup vs real time: {:.0}x)",
        net.now(),
        net.now().as_nanos() as f64 / 1e9 / elapsed.as_secs_f64()
    );
    0
}
