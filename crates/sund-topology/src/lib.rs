//! Topology model, builders, and the native `.sund` file format.
//!
//! A [`TopologySpec`] is a declarative description of a network: devices
//! (with model parameters), links, and per-device configuration expressed
//! as IOS command lines. Building a spec constructs a live
//! [`Network`](sund_sim::Network) by applying the configuration through
//! the same interpreter a user types into — there is no separate config
//! path to drift out of sync.
//!
//! The `.sund` format is JSON with a `format_version` field; output is
//! deterministic (ordered maps, stable key order) so files are suitable
//! for version control.

pub mod catalog;
pub mod sbf;
use std::fmt;

use serde::{Deserialize, Serialize};
use sund_core::{NodeId, PortId};
use sund_devices::{DeviceKind, DeviceModel, create_device};
use sund_ios::session::{CliHost, CliSession};
use sund_sim::{LinkConfig, Network};

/// Current `.sund` format version understood by this build.
pub const FORMAT_VERSION: u32 = 1;
/// Format tag written into every file.
pub const FORMAT_TAG: &str = "sund";

/// Errors from building or loading topologies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// Unknown node or port name.
    #[error("{0}")]
    NotFound(String),
    /// A configuration line was rejected.
    #[error("config error on '{node}': {line} — {message}")]
    Config {
        /// Device being configured.
        node: String,
        /// The offending line.
        line: String,
        /// Interpreter message.
        message: String,
    },
    /// Duplicate device name.
    #[error("duplicate device name '{0}'")]
    Duplicate(String),
    /// File format problems.
    #[error("format error: {0}")]
    Format(String),
}

/// One endpoint of a link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    /// Device name.
    pub node: String,
    /// Port name (IOS style, abbreviations accepted).
    pub port: String,
}

impl Endpoint {
    /// Creates an endpoint.
    pub fn new(node: impl Into<String>, port: impl Into<String>) -> Self {
        Endpoint {
            node: node.into(),
            port: port.into(),
        }
    }
}

/// Optional per-device model parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum ModelSpec {
    /// Stable catalog hardware ID.
    Profile { id: u16 },
    /// Catalyst-style switch.
    Switch2960 {
        /// FastEthernet port count.
        fast_ports: u16,
        /// GigabitEthernet uplink count.
        gig_uplinks: u16,
    },
    /// ISR-style router.
    Router2911 {
        /// GigabitEthernet port count.
        gig_ports: u16,
        /// Serial port count.
        serial_ports: u16,
    },
    /// Router with an explicit FastEthernet / GigabitEthernet / Serial
    /// layout (e.g. Packet Tracer 1841/2811 models).
    RouterPorts {
        /// FastEthernet port count (numbered `0/0…`).
        fast_ports: u16,
        /// GigabitEthernet port count (numbered `0/0…`).
        gig_ports: u16,
        /// Serial port count (numbered `0/0/0…`).
        serial_ports: u16,
    },
}

/// One device in the topology.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSpec {
    /// Unique device name.
    pub name: String,
    /// Device kind ("pc", "switch", "router").
    pub kind: String,
    /// Optional model parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSpec>,
    /// IOS configuration lines applied at build time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config: Vec<String>,
}

impl NodeSpec {
    /// Creates a node spec with no configuration.
    pub fn new(name: impl Into<String>, kind: &str) -> Self {
        NodeSpec {
            name: name.into(),
            kind: kind.to_string(),
            model: None,
            config: Vec::new(),
        }
    }
}

/// One link in the topology.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkSpec {
    /// Endpoint A.
    pub a: Endpoint,
    /// Endpoint B.
    pub b: Endpoint,
    /// Bandwidth override (bits per second).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_bps: Option<u64>,
    /// One-way latency override (microseconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_us: Option<u64>,
    /// Egress queue limit per direction, including frame headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_capacity_bytes: Option<u64>,
}

/// A declarative topology.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologySpec {
    /// Format tag (always "sund").
    pub format: String,
    /// Format version.
    pub format_version: u32,
    /// Topology name.
    pub name: String,
    /// Optional editor coordinates in logical pixels by node name.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub positions: std::collections::BTreeMap<String, (i32, i32)>,
    /// Optional local learning activity, including saved progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<sund_activity::Activity>,
    /// Devices.
    pub nodes: Vec<NodeSpec>,
    /// Links.
    pub links: Vec<LinkSpec>,
}

impl TopologySpec {
    /// Creates an empty topology with the current format tags.
    pub fn new(name: impl Into<String>) -> Self {
        TopologySpec {
            format: FORMAT_TAG.to_string(),
            format_version: FORMAT_VERSION,
            name: name.into(),
            positions: Default::default(),
            activity: None,
            nodes: Vec::new(),
            links: Vec::new(),
        }
    }

    /// Adds a device.
    pub fn with_node(mut self, spec: NodeSpec) -> Self {
        self.nodes.push(spec);
        self
    }

    /// Adds a link.
    pub fn with_link(mut self, spec: LinkSpec) -> Self {
        self.links.push(spec);
        self
    }

    /// Serializes to pretty JSON (deterministic field order from the
    /// struct definition).
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// Parses from JSON, validating the format tag and version.
    pub fn from_json(text: &str) -> Result<Self, BuildError> {
        let mut spec: TopologySpec =
            serde_json::from_str(text).map_err(|e| BuildError::Format(e.to_string()))?;
        if spec.format != FORMAT_TAG {
            return Err(BuildError::Format(format!(
                "not a .sund file (format tag '{}')",
                spec.format
            )));
        }
        if spec.format_version > FORMAT_VERSION {
            return Err(BuildError::Format(format!(
                "file version {} is newer than supported version {FORMAT_VERSION}",
                spec.format_version
            )));
        }
        if let Some(activity) = &spec.activity {
            activity
                .validate()
                .map_err(|e| BuildError::Format(e.into()))?;
        }
        // Earlier JSON documents with the same schema may carry version zero.
        if spec.format_version == 0 {
            spec.format_version = 1;
        }
        Ok(spec)
    }

    /// Builds the topology into a running [`Network`].
    pub fn build(&self) -> Result<Network, BuildError> {
        let mut net = Network::new();
        let mut ids = std::collections::HashMap::with_capacity(self.nodes.len());

        for node in &self.nodes {
            let kind = DeviceKind::parse(&node.kind).ok_or_else(|| {
                BuildError::NotFound(format!("unknown device kind '{}'", node.kind))
            })?;
            let model = match node.model {
                Some(ModelSpec::Profile { id }) => catalog::by_id(id)
                    .filter(|p| p.kind == node.kind)
                    .ok_or_else(|| {
                        BuildError::Format(format!("Invalid profile {id} for {}", node.kind))
                    })?
                    .hardware(),
                Some(ModelSpec::Switch2960 {
                    fast_ports,
                    gig_uplinks,
                }) => DeviceModel::Switch2960 {
                    fast_ports,
                    gig_uplinks,
                },
                Some(ModelSpec::Router2911 {
                    gig_ports,
                    serial_ports,
                }) => DeviceModel::Router2911 {
                    gig_ports,
                    serial_ports,
                },
                Some(ModelSpec::RouterPorts {
                    fast_ports,
                    gig_ports,
                    serial_ports,
                }) => DeviceModel::RouterPorts {
                    fast_ports,
                    gig_ports,
                    serial_ports,
                },
                None => match kind {
                    DeviceKind::Hub => DeviceModel::Hub,
                    DeviceKind::Switch => DeviceModel::Switch2960 {
                        fast_ports: 8,
                        gig_uplinks: 1,
                    },
                    DeviceKind::Router => DeviceModel::Router2911 {
                        gig_ports: 2,
                        serial_ports: 2,
                    },
                    _ => DeviceModel::Pc,
                },
            };
            let count = match (kind, &model) {
                (DeviceKind::Hub, DeviceModel::Hub) => {
                    if !node.config.is_empty() {
                        return Err(BuildError::Format(format!(
                            "{} is an unmanaged hub",
                            node.name
                        )));
                    }
                    8
                }
                (DeviceKind::Pc, DeviceModel::Pc) => 1,
                (
                    DeviceKind::Switch,
                    DeviceModel::Multilayer {
                        fast_ports,
                        gig_uplinks,
                    }
                    | DeviceModel::Switch2960 {
                        fast_ports,
                        gig_uplinks,
                    },
                ) => u32::from(*fast_ports) + u32::from(*gig_uplinks),
                (
                    DeviceKind::Router,
                    DeviceModel::Router2911 {
                        gig_ports,
                        serial_ports,
                    },
                ) => u32::from(*gig_ports) + u32::from(*serial_ports),
                (
                    DeviceKind::Router,
                    DeviceModel::RouterPorts {
                        fast_ports,
                        gig_ports,
                        serial_ports,
                    },
                ) => u32::from(*fast_ports) + u32::from(*gig_ports) + u32::from(*serial_ports),
                _ => {
                    return Err(BuildError::Format(format!(
                        "Unsupported hardware for {} ({})",
                        node.name, node.kind
                    )));
                }
            };
            if count > 1024 {
                return Err(BuildError::Format(format!(
                    "Too many interfaces on {}",
                    node.name
                )));
            }
            let name = node.name.clone();
            let node_id = net
                .add_node(name.clone(), |id, name| {
                    create_device(kind, &model, id, name)
                })
                .map_err(|e| BuildError::Duplicate(e.to_string()))?;
            ids.insert(node.name.as_str(), node_id);

            if !node.config.is_empty() {
                apply_config(&mut net, node_id, &node.name, &node.config)?;
            }
        }

        for link in &self.links {
            let node_a = lookup(&ids, &link.a.node)?;
            let node_b = lookup(&ids, &link.b.node)?;
            let port_a = resolve(&net, node_a, &link.a.port)?;
            let port_b = resolve(&net, node_b, &link.b.port)?;

            let mut config = {
                let bw_a = net
                    .device(node_a)
                    .and_then(|d| d.ports().get(port_a as usize))
                    .map(|p| p.default_bandwidth_bps)
                    .unwrap_or(100_000_000);
                let bw_b = net
                    .device(node_b)
                    .and_then(|d| d.ports().get(port_b as usize))
                    .map(|p| p.default_bandwidth_bps)
                    .unwrap_or(100_000_000);
                LinkConfig::ethernet(bw_a.min(bw_b))
            };
            if let Some(bw) = link.bandwidth_bps {
                config.bandwidth_bps = bw;
            }
            if let Some(us) = link.latency_us {
                config.latency = std::time::Duration::from_micros(us);
            } else if [node_a, node_b]
                .iter()
                .any(|&id| net.device(id).is_some_and(|d| d.is_repeater()))
            {
                // Split the default cable delay across the two spokes. Four
                // microseconds round trip stays inside a 100 Mb/s slot.
                config.latency = std::time::Duration::from_micros(1);
            }
            if let Some(bytes) = link.queue_capacity_bytes {
                config.queue_capacity_bytes = bytes;
            }
            net.connect((node_a, port_a), (node_b, port_b), config)
                .map_err(|e| BuildError::NotFound(e.to_string()))?;
        }

        Ok(net)
    }
}

fn lookup(ids: &std::collections::HashMap<&str, NodeId>, name: &str) -> Result<NodeId, BuildError> {
    ids.get(name)
        .copied()
        .ok_or_else(|| BuildError::NotFound(format!("device '{name}' not found")))
}

fn resolve(net: &Network, node: NodeId, port: &str) -> Result<u16, BuildError> {
    let device = net
        .device(node)
        .ok_or_else(|| BuildError::NotFound(format!("device '{}' not found", node)))?;
    sund_devices::naming::resolve_port(device.ports(), port).ok_or_else(|| {
        BuildError::NotFound(format!("port '{port}' not found on '{}'", device.name()))
    })
}

/// Applies configuration lines through the IOS interpreter, collecting
/// errors. Configuration application is quiet: interpreter output is
/// captured and only shown on failure.
fn apply_config(
    net: &mut Network,
    node: NodeId,
    name: &str,
    lines: &[String],
) -> Result<(), BuildError> {
    // PCs use the console command set (no config mode); switches and
    // routers start in global configuration mode, like a saved config body.
    let start_mode = {
        let is_pc = net
            .device(node)
            .map(|d| d.kind_name() == "PC")
            .unwrap_or(false);
        if is_pc {
            sund_ios::Mode::PcConsole
        } else {
            sund_ios::Mode::GlobalConfig
        }
    };
    let mut host = BuildHost {
        net,
        node,
        output: Vec::new(),
    };
    let mut session = CliSession::in_mode(start_mode);
    session.set_apply_mode(true);
    for line in lines {
        session.execute_apply(&mut host, line);
        if let Some(first_error) = host.output.iter().find(|l| l.starts_with('%')) {
            return Err(BuildError::Config {
                node: name.to_string(),
                line: line.clone(),
                message: first_error.clone(),
            });
        }
        host.output.clear();
    }
    Ok(())
}

/// A [`CliHost`] used during topology construction.
struct BuildHost<'a> {
    net: &'a mut Network,
    node: NodeId,
    output: Vec<String>,
}

impl<'a> CliHost for BuildHost<'a> {
    fn network(&mut self) -> &mut Network {
        self.net
    }

    fn node(&mut self) -> NodeId {
        self.node
    }

    fn write_line(&mut self, line: &str) {
        self.output.push(line.to_string());
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.node, self.port)
    }
}

/// Extracts the port of an endpoint as a full [`PortId`].
pub fn endpoint_port_id(ep: &Endpoint, net: &Network) -> Option<PortId> {
    let node = net.node_by_name(&ep.node)?;
    let port = resolve(net, node, &ep.port).ok()?;
    Some(PortId::new(node.0, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec() -> TopologySpec {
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

    #[test]
    fn builds_two_pcs_through_switch() {
        let spec = sample_spec();
        let mut net = spec.build().unwrap();
        net.act_on_device(net.node_by_name("PC0").unwrap(), |dev, ctx| {
            let pc = dev.as_any_mut().downcast_mut::<Pc>().unwrap();
            pc.ping(ctx, std::net::Ipv4Addr::new(192, 168, 1, 2))
                .unwrap();
        });
        net.run_quiescent(100_000);
        let outcome = net
            .device_as::<Pc>(net.node_by_name("PC0").unwrap())
            .unwrap()
            .stack
            .last_outcome_for(std::net::Ipv4Addr::new(192, 168, 1, 2));
        if std::env::var("SUND_DEBUG").is_ok() {
            eprintln!("stats: {:?}", net.stats());
            for e in net.log().entries().take(40) {
                eprintln!("{e}");
            }
        }
        let outcome = outcome.unwrap();
        assert_eq!(outcome.received, 4);
    }

    #[test]
    fn json_roundtrip_is_stable() {
        let spec = sample_spec();
        let json1 = spec.to_json();
        let parsed = TopologySpec::from_json(&json1).unwrap();
        let json2 = parsed.to_json();
        assert_eq!(json1, json2);
        assert_eq!(parsed.format, "sund");
        assert_eq!(parsed.format_version, 1);
    }

    #[test]
    fn rejects_wrong_format_tag() {
        let bad = r#"{"format":"other","format_version":1,"name":"x","nodes":[],"links":[]}"#;
        assert!(TopologySpec::from_json(bad).is_err());
    }

    #[test]
    fn rejects_unknown_device_kind() {
        let spec = TopologySpec::new("bad").with_node(NodeSpec::new("X", "quantum-router"));
        assert!(spec.build().is_err());
    }

    #[test]
    fn rejects_unknown_port_in_link() {
        let spec = TopologySpec::new("bad")
            .with_node(NodeSpec::new("A", "pc"))
            .with_node(NodeSpec::new("B", "pc"))
            .with_link(LinkSpec {
                a: Endpoint::new("A", "Fa0"),
                b: Endpoint::new("B", "Fa99"),
                bandwidth_bps: None,
                latency_us: None,
                queue_capacity_bytes: None,
            });
        assert!(spec.build().is_err());
    }

    use sund_devices::Pc;
}
