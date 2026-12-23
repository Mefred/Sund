//! Shared document, interpreter and simulation controller. No platform I/O.
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use sund_core::NodeId;
use sund_devices::{Pc, Router};
use sund_ios::{
    Mode,
    session::{CliHost, CliSession},
};
use sund_sim::{Network, PortState};
use sund_topology::{Endpoint, LinkSpec, ModelSpec, NodeSpec, TopologySpec};

#[derive(Deserialize, Debug)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Edit {
    Add {
        model: String,
        x: i32,
        y: i32,
    },
    Move {
        positions: BTreeMap<String, (i32, i32)>,
    },
    Delete {
        names: Vec<String>,
    },
    Duplicate {
        names: Vec<String>,
    },
    Connect {
        a: Endpoint,
        b: Endpoint,
        mbps: Option<u32>,
    },
    Disconnect {
        index: usize,
    },
    Rename {
        title: String,
    },
    Activity {
        activity: Option<sund_activity::Activity>,
    },
    Undo,
    Redo,
}

pub struct Studio {
    pub doc: TopologySpec,
    pub net: Network,
    undo: Vec<TopologySpec>,
    redo: Vec<TopologySpec>,
    sessions: HashMap<String, Terminal>,
}
#[derive(serde::Serialize, Debug)]
pub struct TerminalView {
    pub prompt: String,
    pub output: Vec<String>,
    pub history: Vec<String>,
    pub completion: Option<String>,
}

#[derive(Default)]
struct Terminal {
    cli: Option<CliSession>,
    lines: Vec<String>,
    context: Option<String>,
}
struct Host<'a> {
    net: &'a mut Network,
    node: NodeId,
    out: Vec<String>,
}
impl CliHost for Host<'_> {
    fn network(&mut self) -> &mut Network {
        self.net
    }
    fn node(&mut self) -> NodeId {
        self.node
    }
    fn write_line(&mut self, line: &str) {
        self.out.push(line.into())
    }
}

fn build(doc: &TopologySpec) -> Result<Network, String> {
    if let Some(n) = doc
        .nodes
        .iter()
        .find(|n| !matches!(n.kind.as_str(), "pc" | "router" | "switch" | "hub"))
    {
        return Err(format!("Unsupported device kind: {}", n.kind));
    }
    if doc.links.iter().any(|l| l.a.node == l.b.node) {
        return Err("Self cables are unsupported".into());
    }
    doc.build().map_err(|e| e.to_string())
}

fn unique(doc: &TopologySpec, prefix: &str) -> String {
    let existing: std::collections::HashSet<_> =
        doc.nodes.iter().map(|n| n.name.as_str()).collect();
    (0..)
        .map(|i| format!("{prefix}{i}"))
        .find(|s| !existing.contains(s.as_str()))
        .unwrap()
}
impl Studio {
    pub fn new(mut doc: TopologySpec) -> Result<Self, String> {
        for (i, n) in doc.nodes.iter().enumerate() {
            doc.positions
                .entry(n.name.clone())
                .or_insert((120 + (i % 5) as i32 * 180, 160 + (i / 5) as i32 * 140));
        }
        let net = build(&doc)?;
        Ok(Self {
            net,
            doc,
            undo: vec![],
            redo: vec![],
            sessions: HashMap::new(),
        })
    }
    pub fn access_lab() -> Result<Self, String> {
        Self::open("access.sund", include_bytes!("../../../labs/access.sund")).map(|pair| pair.0)
    }
    pub fn relay_lab() -> Result<Self, String> {
        Self::open("relay.sund", include_bytes!("../../../labs/relay.sund")).map(|pair| pair.0)
    }
    pub fn guarded_lab() -> Result<Self, String> {
        Self::open("guarded.sund", include_bytes!("../../../labs/guarded.sund")).map(|pair| pair.0)
    }
    pub fn routed_lab() -> Result<Self, String> {
        Self::open(
            "routed-bundle.sund",
            include_bytes!("../../../labs/routed-bundle.sund"),
        )
        .map(|pair| pair.0)
    }
    pub fn trunk_lab() -> Result<Self, String> {
        Self::open("trunk.sund", include_bytes!("../../../labs/trunk.sund")).map(|pair| pair.0)
    }
    pub fn mst_lab() -> Result<Self, String> {
        Self::open("mst.sund", include_bytes!("../../../labs/mst.sund")).map(|pair| pair.0)
    }
    pub fn guards() -> Result<Self, String> {
        Self::open("guards.sund", include_bytes!("../../../labs/guards.sund")).map(|pair| pair.0)
    }
    pub fn triangle() -> Result<Self, String> {
        Self::open(
            "triangle.sund",
            include_bytes!("../../../labs/triangle.sund"),
        )
        .map(|pair| pair.0)
    }
    pub fn open(filename: &str, data: &[u8]) -> Result<(Self, String), String> {
        if data.starts_with(b"SND")
            || filename.to_lowercase().ends_with(".sund")
            || filename.to_lowercase().ends_with(".sbf")
        {
            let doc = TopologySpec::from_bytes(data).map_err(|e| e.to_string())?;
            return Ok((Self::new(doc)?, String::new()));
        }
        let decoded = sund_compat::pkt::decode(data).map_err(|e| e.to_string())?;
        let pt = sund_compat::schema::parse(&decoded.xml).map_err(|e| e.to_string())?;
        let plan = sund_compat::import::plan(&pt, filename);
        let message = format!(
            "Topology only • {} devices, {} links • {} devices and {} links skipped. Activity grading unsupported.\n{}",
            plan.devices_imported,
            plan.links_imported,
            plan.devices_skipped,
            plan.links_skipped,
            plan.diagnostics
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n")
        );
        if plan.spec.nodes.is_empty() || plan.worst_severity() == Some(sund_compat::Severity::Error)
        {
            return Err(message);
        }
        Ok((Self::new(plan.spec)?, message))
    }
    pub fn edit(&mut self, edit: Edit) -> Result<Vec<String>, String> {
        let mut d = self.doc.clone();
        let mut selected = vec![];
        let mut direction = 0;
        match edit {
            Edit::Activity { mut activity } => {
                if let Some(a) = activity.as_mut() {
                    a.best = 0;
                    a.attempts = 0;
                    a.validate()?;
                }
                d.activity = activity;
            }
            Edit::Undo => {
                d = self.undo.last().ok_or("Nothing to undo")?.clone();
                direction = -1
            }
            Edit::Redo => {
                d = self.redo.last().ok_or("Nothing to redo")?.clone();
                direction = 1
            }
            Edit::Rename { title } => d.name = title,
            Edit::Move { positions } => {
                for (k, v) in positions {
                    *d.positions.get_mut(&k).ok_or("Unknown node")? = v
                }
            }
            Edit::Add { model, x, y } => {
                let profile = sund_topology::catalog::PROFILES
                    .iter()
                    .find(|p| p.key == model)
                    .ok_or("Unsupported hardware")?;
                let prefix = match profile.kind {
                    "hub" => "H",
                    "pc" => "PC",
                    "router" => "R",
                    _ => "SW",
                };
                let mut n = NodeSpec::new(unique(&d, prefix), profile.kind);
                n.model = Some(ModelSpec::Profile { id: profile.id });
                selected.push(n.name.clone());
                d.positions.insert(n.name.clone(), (x, y));
                d.nodes.push(n);
            }
            Edit::Delete { names } => {
                d.nodes.retain(|n| !names.contains(&n.name));
                d.positions.retain(|k, _| !names.contains(k));
                d.links
                    .retain(|l| !names.contains(&l.a.node) && !names.contains(&l.b.node));
            }
            Edit::Duplicate { names } => {
                let mut mapping = HashMap::new();
                for mut n in self
                    .doc
                    .nodes
                    .iter()
                    .filter(|n| names.contains(&n.name))
                    .cloned()
                {
                    let (x, y) = d.positions[&n.name];
                    let name = unique(&d, &format!("{}-", n.name));
                    mapping.insert(n.name.clone(), name.clone());
                    n.name = name.clone();
                    n.config
                        .retain(|s| !s.trim().to_lowercase().starts_with("hostname "));
                    d.positions
                        .insert(name.clone(), (x.saturating_add(60), y.saturating_add(80)));
                    selected.push(name);
                    d.nodes.push(n);
                }
                for mut l in self.doc.links.clone() {
                    if let (Some(a), Some(b)) = (mapping.get(&l.a.node), mapping.get(&l.b.node)) {
                        l.a.node = a.clone();
                        l.b.node = b.clone();
                        d.links.push(l)
                    }
                }
            }
            Edit::Disconnect { index } => {
                if index >= d.links.len() {
                    return Err("Unknown cable".into());
                }
                d.links.remove(index);
            }
            Edit::Connect { mut a, mut b, mbps } => {
                let mut rate = u64::from(mbps.unwrap_or(1000)) * 1_000_000;
                for ep in [&mut a, &mut b] {
                    let id = NodeId(
                        d.nodes
                            .iter()
                            .position(|n| n.name == ep.node)
                            .ok_or("Unknown endpoint")? as u32,
                    );
                    let ports = self.net.device(id).unwrap().ports();
                    let (_, p) = ports
                        .iter()
                        .enumerate()
                        .find(|(i, p)| {
                            !p.name.starts_with("Serial")
                                && (ep.port.is_empty() || p.name == ep.port)
                                && self.net.link_on_port(id, *i as u16).is_none()
                        })
                        .ok_or("Choose an unused Ethernet interface")?;
                    ep.port = p.name.clone();
                    rate = rate.min(p.default_bandwidth_bps);
                }
                d.links.push(LinkSpec {
                    a,
                    b,
                    bandwidth_bps: Some(rate),
                    latency_us: None,
                    queue_capacity_bytes: None,
                });
            }
        }
        // Undo changes the layout and wiring. Keep subsequent terminal edits
        // for every device that survives the transition.
        if direction != 0 {
            for node in &mut d.nodes {
                if let Some(current) = self.doc.nodes.iter().find(|n| n.name == node.name) {
                    node.config.clone_from(&current.config);
                }
            }
        }
        if d.nodes != self.doc.nodes || d.links != self.doc.links {
            let net = build(&d)?;
            self.sessions.retain(|name, _| {
                d.nodes.iter().find(|n| n.name == *name)
                    == self.doc.nodes.iter().find(|n| n.name == *name)
            });
            self.net = net;
        }
        let old = std::mem::replace(&mut self.doc, d);
        if direction < 0 {
            self.undo.pop();
            self.redo.push(old)
        } else {
            if direction > 0 {
                self.redo.pop();
            } else {
                self.redo.clear()
            }
            self.undo.push(old);
            if self.undo.len() > 64 {
                self.undo.remove(0);
            }
        }
        Ok(selected)
    }
    /// Schedule probes without draining the event queue. The UI drives the
    /// scheduler separately, so pause and single-step work during a ping.
    pub fn queue_ping(&mut self, name: &str, target: &str) -> Result<(), String> {
        let id = self
            .doc
            .nodes
            .iter()
            .position(|n| n.name == name)
            .ok_or("Unknown device")?;
        let dst = target
            .trim()
            .parse()
            .map_err(|_| "Queued ping requires an IPv4 address")?;
        self.net
            .act_on_device(NodeId(id as u32), |dev, ctx| {
                let result = if let Some(pc) = dev.as_any_mut().downcast_mut::<Pc>() {
                    pc.ping(ctx, dst)
                } else if let Some(router) = dev.as_any_mut().downcast_mut::<Router>() {
                    router.ping(ctx, dst)
                } else if let Some(sw) = dev.as_any_mut().downcast_mut::<sund_devices::Switch>() {
                    sw.ping(ctx, dst)
                } else {
                    return Err("Ping requires a PC or router".to_string());
                };
                result
                    .map(|_| ())
                    .map_err(|e| format!("Cannot queue ping: {e:?}"))
            })
            .ok_or("Device missing")?
    }

    /// Include sources learned since the last configuration edit without
    /// making packet arrivals into undoable editor commands.
    pub fn snapshot(&self) -> TopologySpec {
        let mut doc = self.doc.clone();
        for (id, n) in doc.nodes.iter_mut().enumerate() {
            let Some(sw) = self
                .net
                .device_as::<sund_devices::Switch>(NodeId(id as u32))
            else {
                continue;
            };
            for p in &sw.kernel.ports {
                let Some(sec) = &p.security else { continue };
                for (mac, a) in &sec.learned {
                    if a.kind != sund_devices::secure::Kind::Sticky {
                        continue;
                    }
                    let line = format!("switchport port-security mac-address sticky {mac}");
                    let block = [format!("interface {}", p.name), line, "exit".into()];
                    if !n.config.windows(3).any(|w| w == block) {
                        n.config.extend(block);
                    }
                }
            }
        }
        doc
    }
    pub fn grade(&mut self) -> Result<String, String> {
        let a = self.doc.activity.as_mut().ok_or("No activity attached")?;
        a.grade(&self.net).map_err(str::to_owned)
    }
    /// Fast-forward pending events without waiting for periodic timers to stop.
    pub fn skip_minute(&mut self) -> bool {
        self.net
            .run_bounded(std::time::Duration::from_secs(60), 20_000)
    }
    pub fn advance(&mut self, count: usize) -> usize {
        (0..count.min(256))
            .take_while(|_| self.net.step().is_some())
            .count()
    }
    pub fn terminal(&mut self, name: &str, line: &str, tab: bool) -> Result<TerminalView, String> {
        let idx = self
            .doc
            .nodes
            .iter()
            .position(|n| n.name == name)
            .ok_or("Unknown device")?;
        if self.doc.nodes[idx].kind == "hub" {
            return Err("Unmanaged hub has no console".into());
        }
        let node = NodeId(idx as u32);
        let mut host = Host {
            net: &mut self.net,
            node,
            out: vec![],
        };
        let t = self.sessions.entry(name.into()).or_default();
        let cli = t
            .cli
            .get_or_insert_with(|| CliSession::for_device(&mut host));
        let mut completion = None;
        if tab {
            let (s, opts) = cli.tab_complete(&host, line);
            completion = Some(s);
            if opts.len() > 1 {
                t.lines.push(opts.join("  "))
            }
        } else if !line.trim().is_empty() {
            let before = cli.mode();
            t.lines.push(format!("{} {line}", cli.prompt(&mut host)));
            cli.execute(&mut host, line);
            let cfg = &mut self.doc.nodes[idx].config;
            if before == Mode::PrivExec
                && cli.mode() == Mode::UserExec
                && host.out.iter().any(|l| l.starts_with("Reload requested"))
            {
                *cfg = host
                    .net
                    .device_as::<Router>(node)
                    .and_then(|r| r.startup_config.clone())
                    .or_else(|| {
                        host.net
                            .device_as::<sund_devices::Switch>(node)
                            .and_then(|s| s.startup_config.clone())
                    })
                    .unwrap_or_default();
                t.context = None;
            }
            if !host
                .out
                .iter()
                .any(|s| s.lines().any(|l| l.trim_start().starts_with('%')))
                && !line.contains('?')
            {
                let cmd = line.trim().to_lowercase();
                let after = cli.mode();
                // Store accepted configuration in independently replayable blocks.
                if before == Mode::PcConsole {
                    if let Some(pc) = host.net.device_as::<Pc>(node) {
                        let mut lines = vec![];
                        if let Some(i) = pc.stack.interface(0) {
                            if let (Some(ip), Some(mask)) = (i.ip, i.mask) {
                                lines.push(format!("ipconfig /ip {ip} {mask}"));
                            }
                        }
                        if let Some(g) = pc.gateway() {
                            lines.push(format!("ipconfig /dg {g}"))
                        }
                        if let Some(d) = pc.dns_server {
                            lines.push(format!("ipconfig /dns {d}"))
                        }
                        if let Some(v) = &pc.stack.v6 {
                            lines.extend(v.config(true));
                        }
                        *cfg = lines;
                    }
                } else if !cmd.starts_with("do ")
                    && !cmd.split_whitespace().next().is_some_and(|v| {
                        "show".starts_with(v)
                            && (v.len() >= 3
                                || cmd.contains("|")
                                || matches!(before, Mode::GlobalConfig))
                    })
                {
                    if after == Mode::GlobalConfig {
                        if before == Mode::GlobalConfig {
                            cfg.push(line.into())
                        }
                        t.context = None;
                    } else if !matches!(after, Mode::PrivExec | Mode::UserExec) {
                        if before != after || before == Mode::GlobalConfig {
                            cfg.extend([line.into(), "exit".into()]);
                            t.context = Some(line.into())
                        } else if let Some(ctx) = &t.context {
                            cfg.extend([ctx.clone(), line.into(), "exit".into()]);
                        }
                    }
                }
            }
            t.lines.append(&mut host.out);
            if t.lines.len() > 800 {
                t.lines.drain(..t.lines.len() - 800);
            }
        }
        let history = cli.history();
        Ok(TerminalView {
            prompt: cli.prompt(&mut host),
            output: t.lines.clone(),
            history: history[history.len().saturating_sub(500)..].to_vec(),
            completion,
        })
    }
}

pub mod presentation;
pub fn demo_spec() -> TopologySpec {
    TopologySpec::new("two-pcs")
        .with_node(NodeSpec {
            name: "PC0".into(),
            kind: "pc".into(),
            model: None,
            config: vec!["ipconfig /ip 192.168.1.1 255.255.255.0".into()],
        })
        .with_node(NodeSpec::new("SW0", "switch"))
        .with_node(NodeSpec {
            name: "PC1".into(),
            kind: "pc".into(),
            model: None,
            config: vec!["ipconfig /ip 192.168.1.2 255.255.255.0".into()],
        })
        .with_link(sund_topology::LinkSpec {
            a: sund_topology::Endpoint::new("PC0", "Fa0"),
            b: sund_topology::Endpoint::new("SW0", "Fa0/1"),
            bandwidth_bps: None,
            latency_us: None,
            queue_capacity_bytes: None,
        })
        .with_link(sund_topology::LinkSpec {
            a: sund_topology::Endpoint::new("SW0", "Fa0/2"),
            b: sund_topology::Endpoint::new("PC1", "Fa0"),
            bandwidth_bps: None,
            latency_us: None,
            queue_capacity_bytes: None,
        })
}

pub fn empty() -> TopologySpec {
    TopologySpec::new("Untitled lab")
}

pub use sund_topology::catalog::PROFILES;
