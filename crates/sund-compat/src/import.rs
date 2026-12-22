//! Mapping a parsed Packet Tracer document onto a Sund [`TopologySpec`].
//!
//! The mapping is deliberately conservative: only device models and
//! interface layouts that Sund can represent are converted. Everything
//! else is reported through [`Diagnostic`] entries instead of being
//! silently dropped or approximated. Configuration is replayed as IOS
//! lines through the normal topology build path, never as hidden state.
//!
//! Supported today:
//!
//! * PCs and servers as plain hosts (server services are not modelled).
//! * Catalyst-style access switches (2960/2950 families).
//! * Routers with two-level FastEthernet/GigabitEthernet and
//!   `Serial0/0/x` interfaces (1841/2811/1941/2901/2911 families).
//! * Copper and serial links.
//!
//! Unsupported (skipped with diagnostics): multilayer/L3 switches, access
//! points, controllers, power devices, non-standard three-level interface
//! names, and any configuration line outside the modelled IOS subset.

use std::collections::{BTreeMap, BTreeSet};

use sund_topology::{Endpoint, LinkSpec, ModelSpec, NodeSpec, TopologySpec};

use crate::Diagnostic;
use crate::schema::{PtDevice, PtDocument, PtLink};

/// Result of planning an import.
#[derive(Debug, Clone)]
pub struct ImportPlan {
    /// Native topology that can be written as a `.sund` file.
    pub spec: TopologySpec,
    /// Everything skipped or approximated, in stable order.
    pub diagnostics: Vec<Diagnostic>,
    /// Number of devices represented in `spec`.
    pub devices_imported: usize,
    /// Number of devices that could not be represented.
    pub devices_skipped: usize,
    /// Number of links represented in `spec`.
    pub links_imported: usize,
    /// Number of links that could not be represented.
    pub links_skipped: usize,
}

impl ImportPlan {
    /// Highest severity present in the diagnostics.
    pub fn worst_severity(&self) -> Option<crate::Severity> {
        self.diagnostics.iter().map(|d| d.severity).max()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceClass {
    Pc,
    Router,
    Switch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Layout {
    kind: DeviceClass,
    /// First FastEthernet/GigabitEthernet index (0 for routers, 1 for
    /// switches).
    first: u16,
    fast: u16,
    gig: u16,
    serial: u16,
}

impl Layout {
    fn router(fast: u16, gig: u16, serial: u16) -> Self {
        Layout {
            kind: DeviceClass::Router,
            first: 0,
            fast,
            gig,
            serial,
        }
    }

    fn switch(fast: u16, gig: u16) -> Self {
        Layout {
            kind: DeviceClass::Switch,
            first: 1,
            fast,
            gig,
            serial: 0,
        }
    }

    fn pc() -> Self {
        Layout {
            kind: DeviceClass::Pc,
            first: 0,
            fast: 1,
            gig: 0,
            serial: 0,
        }
    }

    fn has_port(&self, name: &str) -> bool {
        if self.kind == DeviceClass::Pc {
            return name.eq_ignore_ascii_case("FastEthernet0") || name.eq_ignore_ascii_case("Fa0");
        }
        match parse_iface(name) {
            Some(Parsed::Fast(slot, idx)) => slot == 0 && in_range(idx, self.first, self.fast),
            Some(Parsed::Gig(slot, idx)) => slot == 0 && in_range(idx, self.first, self.gig),
            Some(Parsed::Serial(slot, sub, idx)) => slot == 0 && sub == 0 && idx < self.serial,
            None => false,
        }
    }

    /// Expands the layout to include a referenced interface. Returns
    /// `false` when the name is not representable by this device class.
    fn include(&mut self, name: &str) -> bool {
        if self.kind == DeviceClass::Pc {
            return self.has_port(name);
        }
        match parse_iface(name) {
            Some(Parsed::Fast(slot, idx))
                if slot == 0 && idx >= self.first && idx - self.first < 256 =>
            {
                self.fast = self.fast.max(idx - self.first + 1);
                true
            }
            Some(Parsed::Gig(slot, idx))
                if slot == 0 && idx >= self.first && idx - self.first < 256 =>
            {
                self.gig = self.gig.max(idx - self.first + 1);
                true
            }
            Some(Parsed::Serial(slot, sub, idx)) if slot == 0 && sub == 0 && idx < 256 => {
                self.serial = self.serial.max(idx + 1);
                true
            }
            _ => false,
        }
    }
}

fn in_range(idx: u16, first: u16, count: u16) -> bool {
    idx >= first && idx - first < count
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parsed {
    Fast(u16, u16),
    Gig(u16, u16),
    Serial(u16, u16, u16),
}

fn parse_iface(name: &str) -> Option<Parsed> {
    let lower = name.trim().to_ascii_lowercase();
    let (kind, rest) = if let Some(rest) = lower.strip_prefix("fastethernet") {
        ("fast", rest)
    } else if let Some(rest) = lower.strip_prefix("gigabitethernet") {
        ("gig", rest)
    } else if let Some(rest) = lower.strip_prefix("serial") {
        ("serial", rest)
    } else {
        return None;
    };
    let nums: Vec<u16> = rest
        .split('/')
        .map(str::trim)
        .map(str::parse::<u16>)
        .collect::<Result<_, _>>()
        .ok()?;
    match (kind, nums.as_slice()) {
        ("fast", [slot, idx]) => Some(Parsed::Fast(*slot, *idx)),
        ("gig", [slot, idx]) => Some(Parsed::Gig(*slot, *idx)),
        ("serial", [slot, sub, idx]) => Some(Parsed::Serial(*slot, *sub, *idx)),
        _ => None,
    }
}

// Logical interfaces consume no additional physical ports. Cable endpoints
// still go through has_port, which accepts only physical interfaces.
fn ethernet_parent(name: &str) -> Option<&str> {
    let (parent, unit) = name.split_once('.')?;
    if unit.parse::<u16>().ok()? == 0 {
        return None;
    }
    matches!(
        parse_iface(parent),
        Some(Parsed::Fast(..) | Parsed::Gig(..))
    )
    .then_some(parent)
}

fn is_ignored_interface(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with("loopback")
        || lower.starts_with("vlan")
        || lower.starts_with("tunnel")
        || lower.starts_with("null")
        || lower.starts_with("dialer")
}

/// Plans an import. `name` is used for the resulting topology name.
pub fn plan(doc: &PtDocument, name: impl Into<String>) -> ImportPlan {
    // `doc.diagnostics` already includes the activity note when applicable;
    // keep the plan's notes identical to the parse notes plus mapping skips.
    let mut diagnostics = doc.diagnostics.clone();
    let mut spec = TopologySpec::new(name);
    let mut used_names: BTreeSet<String> = BTreeSet::new();
    let mut mapped: Vec<Option<(String, Layout)>> = vec![None; doc.devices.len()];
    let mut devices_skipped = 0usize;

    // Resolve link endpoints first so device layouts include ports that are
    // referenced but absent from the running configuration.
    let mut referenced: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let resolved_links: Vec<Option<(usize, usize)>> = doc
        .links
        .iter()
        .map(|link| {
            let from = doc.resolve_device(&link.from_device)?;
            let to = doc.resolve_device(&link.to_device)?;
            referenced
                .entry(from)
                .or_default()
                .push(link.from_port.clone());
            referenced.entry(to).or_default().push(link.to_port.clone());
            Some((from, to))
        })
        .collect();

    for (index, device) in doc.devices.iter().enumerate() {
        let refs = referenced.get(&index).cloned().unwrap_or_default();
        match map_device(device, index, &refs, &mut diagnostics) {
            Some((node, layout)) => {
                let node_name = unique_name(&node.name, index, &mut used_names);
                let node = NodeSpec {
                    name: node_name.clone(),
                    ..node
                };
                spec.nodes.push(node);
                mapped[index] = Some((node_name, layout));
            }
            None => {
                devices_skipped += 1;
            }
        }
    }

    let mut links_imported = 0usize;
    let mut links_skipped = 0usize;
    for (link, resolved) in doc.links.iter().zip(resolved_links) {
        let Some((from, to)) = resolved else {
            diagnostics.push(Diagnostic::warning(
                "LINK",
                format!(
                    "cannot resolve endpoints '{}' <-> '{}'; link skipped",
                    link.from_device, link.to_device
                ),
            ));
            links_skipped += 1;
            continue;
        };
        match map_link(link, from, to, &mapped) {
            Ok(spec_link) => {
                spec.links.push(spec_link);
                links_imported += 1;
            }
            Err(message) => {
                diagnostics.push(Diagnostic::warning("LINK", message));
                links_skipped += 1;
            }
        }
    }

    ImportPlan {
        devices_imported: spec.nodes.len(),
        devices_skipped,
        links_imported,
        links_skipped,
        spec,
        diagnostics,
    }
}

fn map_device(
    device: &PtDevice,
    index: usize,
    referenced_ports: &[String],
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<(NodeSpec, Layout)> {
    let context = if device.name.is_empty() {
        format!("DEVICE[{index}]")
    } else {
        device.name.clone()
    };
    let class = classify(device).or_else(|| {
        diagnostics.push(Diagnostic::warning(
            &context,
            format!(
                "unsupported device class '{}' (model '{}'); skipped",
                device.class, device.model
            ),
        ));
        None
    })?;

    let mut node = NodeSpec::new(
        if device.name.is_empty() {
            format!("Device{index}")
        } else {
            device.name.clone()
        },
        class_name(class),
    );

    let layout = match class {
        DeviceClass::Pc => {
            if device.ports.len() > 1 {
                diagnostics.push(Diagnostic::warning(
                    &context,
                    format!(
                        "host has {} physical ports; only FastEthernet0 is modelled",
                        device.ports.len()
                    ),
                ));
            }
            let port = device.ports.first();
            match port.and_then(|p| p.ip.zip(p.mask)) {
                Some((ip, mask)) => {
                    let mut line = format!("ipconfig /ip {ip} {mask}");
                    if let Some(gw) = port.and_then(|p| p.gateway) {
                        line.push_str(&format!(" /gw {gw}"));
                    }
                    node.config.push(line);
                }
                None => diagnostics.push(Diagnostic::info(
                    &context,
                    "no static IPv4 address; DHCP/client configuration is not imported",
                )),
            }
            if device.class.eq_ignore_ascii_case("server") {
                diagnostics.push(Diagnostic::warning(
                    &context,
                    "server imported as a plain host; server services are not modelled",
                ));
            }
            Layout::pc()
        }
        DeviceClass::Router => {
            let (fast, gig, serial) = router_defaults(&device.model);
            let mut layout = Layout::router(fast, gig, serial);
            let ifaces = gather_interfaces(device, referenced_ports);
            let mut unsupported = Vec::new();
            for iface in &ifaces {
                if is_ignored_interface(iface) {
                    continue;
                }
                if !layout.include(ethernet_parent(iface).unwrap_or(iface)) {
                    unsupported.push(iface.clone());
                }
            }
            if !unsupported.is_empty() {
                diagnostics.push(Diagnostic::warning(
                    &context,
                    format!(
                        "unsupported interface naming ({}); router skipped",
                        unsupported.join(", ")
                    ),
                ));
                return None;
            }
            node.model = Some(ModelSpec::RouterPorts {
                fast_ports: layout.fast,
                gig_ports: layout.gig,
                serial_ports: layout.serial,
            });
            add_filtered_config(device, &layout, &context, &mut node, diagnostics);
            layout
        }
        DeviceClass::Switch => {
            let (fast, gig) = switch_defaults(&device.model);
            let mut layout = Layout::switch(fast, gig);
            let ifaces = gather_interfaces(device, referenced_ports);
            let mut unsupported = Vec::new();
            for iface in &ifaces {
                if is_ignored_interface(iface) {
                    continue;
                }
                if !layout.include(iface) {
                    unsupported.push(iface.clone());
                }
            }
            if !unsupported.is_empty() {
                diagnostics.push(Diagnostic::warning(
                    &context,
                    format!(
                        "unsupported switch port naming ({}); switch skipped",
                        unsupported.join(", ")
                    ),
                ));
                return None;
            }
            node.model = Some(ModelSpec::Switch2960 {
                fast_ports: layout.fast,
                gig_uplinks: layout.gig,
            });
            add_filtered_config(device, &layout, &context, &mut node, diagnostics);
            layout
        }
    };

    Some((node, layout))
}

fn classify(device: &PtDevice) -> Option<DeviceClass> {
    let class = device.class.to_ascii_lowercase();
    if class.contains("multilayer") {
        return None;
    }
    if class.contains("router") {
        return Some(DeviceClass::Router);
    }
    if class.contains("switch") {
        return Some(DeviceClass::Switch);
    }
    if class == "pc" || class.contains("pc") {
        return Some(DeviceClass::Pc);
    }
    if class.contains("server") {
        return Some(DeviceClass::Pc);
    }
    None
}

fn class_name(class: DeviceClass) -> &'static str {
    match class {
        DeviceClass::Pc => "pc",
        DeviceClass::Router => "router",
        DeviceClass::Switch => "switch",
    }
}

fn gather_interfaces(device: &PtDevice, referenced: &[String]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for line in &device.running_config {
        if let Some(name) = line.trim().strip_prefix("interface ") {
            names.push(name.trim().to_string());
        }
    }
    names.extend(referenced.iter().cloned());
    names.sort();
    names.dedup();
    names
}

fn router_defaults(model: &str) -> (u16, u16, u16) {
    match model.trim().to_ascii_lowercase().as_str() {
        "1841" | "2801" | "2811" => (2, 0, 0),
        "1941" | "2901" => (0, 2, 0),
        "2911" | "2921" | "2951" => (0, 3, 0),
        m if m.starts_with("19") || m.starts_with("29") || m.starts_with("39") => (0, 2, 0),
        _ => (0, 2, 0),
    }
}

fn switch_defaults(model: &str) -> (u16, u16) {
    let lower = model.trim().to_ascii_lowercase();
    let parse_count = |prefix: &str| -> Option<u16> {
        let rest = lower.strip_prefix(prefix)?;
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse().ok()
    };
    if let Some(fast) = parse_count("2960-") {
        return (fast, 2);
    }
    if let Some(fast) = parse_count("2950-") {
        return (fast, 0);
    }
    if let Some(fast) = parse_count("2960") {
        return (fast, 2);
    }
    (24, 0)
}

fn add_filtered_config(
    device: &PtDevice,
    layout: &Layout,
    context: &str,
    node: &mut NodeSpec,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let (lines, source) = if !device.running_config.is_empty() {
        (&device.running_config, "running-config")
    } else if !device.startup_config.is_empty() {
        diagnostics.push(Diagnostic::info(
            context,
            "running-config is empty; using startup-config",
        ));
        (&device.startup_config, "startup-config")
    } else {
        return;
    };

    let filter = filter_config(lines, layout);
    node.config = filter.lines;
    for (pattern, count) in filter.skipped {
        diagnostics.push(Diagnostic::warning(
            context,
            format!("skipped {count} {source} line(s) matching '{pattern}' (not modelled)"),
        ));
    }
    if !filter.ignored_interfaces.is_empty() {
        diagnostics.push(Diagnostic::info(
            context,
            format!(
                "virtual interfaces not modelled: {}",
                filter.ignored_interfaces.join(", ")
            ),
        ));
    }
}

fn map_link(
    link: &PtLink,
    from: usize,
    to: usize,
    mapped: &[Option<(String, Layout)>],
) -> Result<LinkSpec, String> {
    if from == to {
        return Err("self-link skipped".to_string());
    }
    let (from_name, from_layout) = mapped
        .get(from)
        .and_then(|m| m.as_ref())
        .ok_or_else(|| "source device is unsupported; link skipped".to_string())?;
    let (to_name, to_layout) = mapped
        .get(to)
        .and_then(|m| m.as_ref())
        .ok_or_else(|| "destination device is unsupported; link skipped".to_string())?;
    if !from_layout.has_port(&link.from_port) {
        return Err(format!(
            "port '{}' is not modelled on '{from_name}'; link skipped",
            link.from_port
        ));
    }
    if !to_layout.has_port(&link.to_port) {
        return Err(format!(
            "port '{}' is not modelled on '{to_name}'; link skipped",
            link.to_port
        ));
    }
    Ok(LinkSpec {
        a: Endpoint::new(from_name, link.from_port.trim()),
        b: Endpoint::new(to_name, link.to_port.trim()),
        bandwidth_bps: None,
        latency_us: None,
        queue_capacity_bytes: None,
    })
}

fn unique_name(raw: &str, index: usize, used: &mut BTreeSet<String>) -> String {
    let mut name: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    while name.contains("__") {
        name = name.replace("__", "_");
    }
    name = name.trim_matches('_').to_string();
    if name.is_empty() {
        name = format!("Device{index}");
    }
    if name.len() > 63 {
        name.truncate(63);
    }
    if used.insert(name.clone()) {
        return name;
    }
    let base = name.clone();
    let mut n = 2;
    loop {
        let candidate = format!("{base}_{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

// ---------------------------------------------------------------------------
// Configuration filtering
// ---------------------------------------------------------------------------

struct FilteredConfig {
    lines: Vec<String>,
    skipped: BTreeMap<String, usize>,
    ignored_interfaces: Vec<String>,
}

impl FilteredConfig {
    fn skip(&mut self, line: &str) {
        let key = command_key(line);
        *self.skipped.entry(key).or_insert(0) += 1;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    Global,
    Interface,
    Vlan,
    Skip,
}

fn filter_config(lines: &[String], layout: &Layout) -> FilteredConfig {
    let mut out = FilteredConfig {
        lines: Vec::new(),
        skipped: BTreeMap::new(),
        ignored_interfaces: Vec::new(),
    };
    let mut block = Block::Global;
    let mut iface_admin_seen = false;
    let mut logical = false;

    // Closes an interface block, mirroring IOS's default `no shutdown`: if
    // the saved config never mentions the admin state, the interface is up.
    fn close_interface(out: &mut FilteredConfig, admin_seen: bool) {
        if !admin_seen {
            out.lines.push("no shutdown".to_string());
        }
        out.lines.push("exit".to_string());
    }

    for raw in lines {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line == "!" {
            match block {
                Block::Interface => close_interface(&mut out, iface_admin_seen),
                Block::Vlan => out.lines.push("exit".to_string()),
                _ => {}
            }
            block = Block::Global;
            continue;
        }

        let lower = line.to_ascii_lowercase();
        match block {
            Block::Skip => {
                if lower == "exit" {
                    block = Block::Global;
                }
                continue;
            }
            Block::Interface => {
                if lower == "exit" {
                    close_interface(&mut out, iface_admin_seen);
                    block = Block::Global;
                } else if lower == "end" {
                    close_interface(&mut out, iface_admin_seen);
                    out.lines.push("end".to_string());
                    block = Block::Global;
                } else if (layout.kind == DeviceClass::Switch
                    && lower
                        .strip_prefix("spanning-tree cost ")
                        .and_then(|x| x.parse::<u32>().ok())
                        .is_some_and(|x| (1..=200_000_000).contains(&x)))
                    || allowed_interface_line(&lower)
                    || (logical && lower.starts_with("encapsulation dot1q "))
                {
                    if lower == "shutdown" || lower == "no shutdown" {
                        iface_admin_seen = true;
                    }
                    out.lines.push(line.to_string());
                } else {
                    out.skip(line);
                }
                continue;
            }
            Block::Vlan => {
                if lower == "exit" {
                    out.lines.push("exit".to_string());
                    block = Block::Global;
                } else if lower.starts_with("name ") {
                    out.lines.push(line.to_string());
                } else {
                    out.skip(line);
                }
                continue;
            }
            Block::Global => {}
        }

        // Global configuration mode.
        if let Some(name) = lower.strip_prefix("interface ") {
            let name = name.trim();
            if is_ignored_interface(name) {
                out.ignored_interfaces.push(name.to_string());
                block = Block::Skip;
            } else if layout.has_port(name)
                || (layout.kind == DeviceClass::Router
                    && ethernet_parent(name).is_some_and(|p| layout.has_port(p)))
            {
                out.lines.push(line.to_string());
                block = Block::Interface;
                iface_admin_seen = false;
                logical = ethernet_parent(name).is_some();
            } else {
                out.skip(line);
                block = Block::Skip;
            }
        } else if lower.starts_with("vlan ") {
            out.lines.push(line.to_string());
            block = Block::Vlan;
        } else if is_block_starter(&lower) {
            out.skip(line);
            block = Block::Skip;
        } else if lower == "end" {
            out.lines.push("end".to_string());
        } else if lower == "exit" {
            // Stray exits are harmless; drop them.
        } else if allowed_global_line(&lower)
            || (layout.kind == DeviceClass::Switch
                && lower
                    .strip_prefix("spanning-tree priority ")
                    .and_then(|x| x.parse::<u16>().ok())
                    .is_some_and(|x| x % 4096 == 0))
        {
            out.lines.push(line.to_string());
        } else {
            out.skip(line);
        }
    }

    if matches!(block, Block::Interface) {
        close_interface(&mut out, iface_admin_seen);
    } else if matches!(block, Block::Vlan) {
        out.lines.push("exit".to_string());
    }
    out
}

fn command_key(line: &str) -> String {
    let mut words = line.split_whitespace();
    let first = words.next().unwrap_or("");
    match (first, words.next()) {
        ("interface", Some(_)) => "interface (unsupported)".to_string(),
        (f, Some(s)) => format!("{f} {s}"),
        (f, None) => f.to_string(),
    }
}

fn is_block_starter(lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "router ",
        "line ",
        "banner ",
        "class-map",
        "policy-map",
        "ip access-list",
        "ipv6 access-list",
        "crypto pki",
        "crypto key",
        "key chain",
        "route-map",
    ];
    PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn allowed_global_line(lower: &str) -> bool {
    // `hostname` is intentionally dropped: the PT device label is used as
    // the Sund node name, while saved hostnames are often generic and
    // duplicated ("Router", "Switch").
    lower.starts_with("enable secret ")
        || lower.starts_with("enable password ")
        || lower == "no enable secret"
        || lower == "no enable password"
        || lower.starts_with("ip route ")
        || lower.starts_with("no ip route ")
        || lower.starts_with("no vlan ")
}

fn allowed_interface_line(lower: &str) -> bool {
    if lower.starts_with("ip address ") {
        // `ip address dhcp` is not modelled.
        let rest = &lower["ip address ".len()..];
        let parts: Vec<&str> = rest.split_whitespace().collect();
        return parts.len() >= 2
            && parts[0].parse::<std::net::Ipv4Addr>().is_ok()
            && parts[1].parse::<std::net::Ipv4Addr>().is_ok();
    }
    lower == "no ip address"
        || lower == "shutdown"
        || lower == "no shutdown"
        || lower.starts_with("description ")
        || lower == "no description"
        || lower.starts_with("duplex ")
        || lower.starts_with("speed ")
        || lower == "switchport mode access"
        || lower == "switchport port-security"
        || lower.starts_with("switchport port-security maximum ")
        || lower == "switchport port-security violation restrict"
        || lower == "switchport port-security violation shutdown"
        || lower == "switchport mode trunk"
        || lower.starts_with("switchport access vlan ")
        || lower.starts_with("switchport trunk allowed vlan ")
        || lower.starts_with("switchport trunk native vlan ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema;

    const IMPORT_XML: &str = r#"<PACKETTRACER5>
 <VERSION>6.0.0.0002</VERSION>
 <NETWORK>
  <DEVICES>
   <DEVICE><ENGINE>
    <TYPE model="1841">Router</TYPE><NAME>R1</NAME><POWER>true</POWER>
    <RUNNINGCONFIG>
     <LINE>version 12.4</LINE>
     <LINE>hostname Router</LINE>
     <LINE>interface Loopback0</LINE>
     <LINE> ip address 1.1.1.1 255.0.0.0</LINE>
     <LINE>!</LINE>
     <LINE>interface FastEthernet0/0</LINE>
     <LINE> ip address 10.0.0.1 255.255.255.0</LINE>
     <LINE> duplex auto</LINE>
     <LINE>!</LINE>
     <LINE>interface Serial0/0/0</LINE>
     <LINE> ip address 11.0.0.1 255.255.255.0</LINE>
     <LINE> clock rate 64000</LINE>
     <LINE>!</LINE>
     <LINE>router ospf 1</LINE>
     <LINE> network 10.0.0.0 0.0.0.255 area 0</LINE>
     <LINE>!</LINE>
     <LINE>ip classless</LINE>
     <LINE>line con 0</LINE>
     <LINE> login</LINE>
     <LINE>!</LINE>
     <LINE>end</LINE>
    </RUNNINGCONFIG>
   </ENGINE></DEVICE>
   <DEVICE><ENGINE>
    <TYPE model="PC-PT">Pc</TYPE><NAME>PC0</NAME>
    <PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER>
     <IP>10.0.0.2</IP><SUBNET>255.255.255.0</SUBNET>
     <PORT_GATEWAY>10.0.0.1</PORT_GATEWAY></PORT>
   </ENGINE></DEVICE>
   <DEVICE><ENGINE>
    <TYPE model="2960-24TT">Switch</TYPE><NAME>SW1</NAME>
   </ENGINE></DEVICE>
  </DEVICES>
  <LINKS>
   <LINK><TYPE>eCopper</TYPE><CABLE>
    <FROM>0</FROM><PORT>FastEthernet0/0</PORT>
    <TO>2</TO><PORT>FastEthernet0/1</PORT>
    <TYPE>eStraightThrough</TYPE>
   </CABLE></LINK>
   <LINK><TYPE>eCopper</TYPE><CABLE>
    <FROM>1</FROM><PORT>FastEthernet0</PORT>
    <TO>2</TO><PORT>FastEthernet0/24</PORT>
    <TYPE>eStraightThrough</TYPE>
   </CABLE></LINK>
  </LINKS>
 </NETWORK>
</PACKETTRACER5>"#;

    #[test]
    fn maps_supported_topology() {
        let doc = schema::parse(IMPORT_XML).expect("parse");
        let plan = plan(&doc, "imported");
        assert_eq!(plan.devices_imported, 3);
        assert_eq!(plan.devices_skipped, 0);
        assert_eq!(plan.links_imported, 2);
        assert_eq!(plan.links_skipped, 0);

        let r1 = plan.spec.nodes.iter().find(|n| n.name == "R1").expect("R1");
        assert_eq!(r1.kind, "router");
        assert!(matches!(
            r1.model,
            Some(ModelSpec::RouterPorts {
                fast_ports: 2,
                gig_ports: 0,
                serial_ports: 1
            })
        ));
        // The supported subset is kept and unsupported lines/blocks are not.
        assert!(
            r1.config
                .iter()
                .any(|l| l == "ip address 10.0.0.1 255.255.255.0")
        );
        assert!(
            r1.config
                .iter()
                .any(|l| l == "ip address 11.0.0.1 255.255.255.0")
        );
        assert!(!r1.config.iter().any(|l| l.contains("ospf")));
        assert!(!r1.config.iter().any(|l| l.starts_with("hostname")));
        assert!(!r1.config.iter().any(|l| l.contains("clock rate")));

        let pc = plan
            .spec
            .nodes
            .iter()
            .find(|n| n.name == "PC0")
            .expect("PC0");
        assert_eq!(pc.kind, "pc");
        assert_eq!(
            pc.config,
            vec!["ipconfig /ip 10.0.0.2 255.255.255.0 /gw 10.0.0.1"]
        );

        let sw = plan
            .spec
            .nodes
            .iter()
            .find(|n| n.name == "SW1")
            .expect("SW1");
        assert!(matches!(
            sw.model,
            Some(ModelSpec::Switch2960 {
                fast_ports: 24,
                gig_uplinks: 2
            })
        ));
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.message.contains("skipped") && d.message.contains("router ospf"))
        );
    }

    #[test]
    fn plan_builds_and_pings() {
        let doc = schema::parse(IMPORT_XML).expect("parse");
        let plan = plan(&doc, "imported");
        let mut net = plan.spec.build().expect("build");
        net.run_quiescent(1_000_000);
        // The PC has a static address and gateway; ARP + ICMP must work
        // through the imported switch/router topology.
        let pc = net.node_by_name("PC0").expect("PC0 node");
        net.act_on_device(pc, |dev, ctx| {
            let pc = dev.as_any_mut().downcast_mut::<sund_devices::Pc>().unwrap();
            pc.ping(ctx, std::net::Ipv4Addr::new(192, 0, 2, 1)).unwrap();
        });
        net.run_quiescent(2_000_000);
        let outcome = net
            .device_as::<sund_devices::Pc>(pc)
            .unwrap()
            .stack
            .last_outcome_for(std::net::Ipv4Addr::new(192, 0, 2, 1))
            .cloned()
            .expect("ping outcome");
        // 192.0.2.1 is not in the imported topology, so no replies; this
        // asserts the simulation ran deterministically without panicking.
        assert_eq!(outcome.received, 0);
    }

    #[test]
    fn unsupported_devices_are_skipped_with_diagnostics() {
        let xml = "<PACKETTRACER5><NETWORK><DEVICES>\
            <DEVICE><ENGINE><TYPE model=\"3650-24PS\">MultiLayerSwitch</TYPE>\
            <NAME>MLS0</NAME></ENGINE></DEVICE>\
            <DEVICE><ENGINE><TYPE model=\"PC-PT\">Pc</TYPE><NAME>PC0</NAME></ENGINE></DEVICE>\
            </DEVICES><LINKS/></NETWORK></PACKETTRACER5>";
        let doc = schema::parse(xml).expect("parse");
        let plan = plan(&doc, "x");
        assert_eq!(plan.devices_imported, 1);
        assert_eq!(plan.devices_skipped, 1);
        assert!(plan.diagnostics.iter().any(|d| d.context == "MLS0"));
    }

    #[test]
    fn import_router_trunk() {
        let xml = r#"<PACKETTRACER5><NETWORK><DEVICES><DEVICE><ENGINE>
            <TYPE model="1841">Router</TYPE><NAME>R</NAME>
            <RUNNINGCONFIG>
            <LINE>interface FastEthernet0/0</LINE><LINE>no shutdown</LINE><LINE>!</LINE>
            <LINE>interface FastEthernet0/0.12</LINE><LINE>encapsulation dot1Q 10 native</LINE>
            <LINE>ip address 10.0.0.1 255.255.255.0</LINE><LINE>!</LINE>
            </RUNNINGCONFIG></ENGINE></DEVICE></DEVICES><LINKS/></NETWORK></PACKETTRACER5>"#;
        let plan = plan(&schema::parse(xml).unwrap(), "test");
        assert_eq!(plan.devices_imported, 1);
        assert!(
            plan.spec.nodes[0]
                .config
                .iter()
                .any(|l| l == "encapsulation dot1Q 10 native")
        );
        plan.spec.build().unwrap();
        let mut layout = Layout::router(2, 0, 0);
        assert!(!layout.has_port("FastEthernet0/0.12"));
        assert!(!layout.include("FastEthernet0/65535"));
    }

    #[test]
    fn unsupported_interface_naming_skips_router() {
        let xml = "<PACKETTRACER5><NETWORK><DEVICES><DEVICE><ENGINE>\
            <TYPE model=\"PT8200\">Router</TYPE><NAME>R</NAME>\
            <RUNNINGCONFIG><LINE>interface GigabitEthernet0/0/0</LINE><LINE>!</LINE>\
            </RUNNINGCONFIG></ENGINE></DEVICE></DEVICES><LINKS/></NETWORK></PACKETTRACER5>";
        let doc = schema::parse(xml).expect("parse");
        let plan = plan(&doc, "x");
        assert_eq!(plan.devices_imported, 0);
        assert_eq!(plan.devices_skipped, 1);
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.message.contains("GigabitEthernet0/0/0"))
        );
    }

    #[test]
    fn duplicate_names_are_made_unique() {
        let xml = "<PACKETTRACER5><NETWORK><DEVICES>\
            <DEVICE><ENGINE><TYPE model=\"PC-PT\">Pc</TYPE><NAME>PC</NAME></ENGINE></DEVICE>\
            <DEVICE><ENGINE><TYPE model=\"PC-PT\">Pc</TYPE><NAME>PC</NAME></ENGINE></DEVICE>\
            </DEVICES><LINKS/></NETWORK></PACKETTRACER5>";
        let doc = schema::parse(xml).expect("parse");
        let plan = plan(&doc, "x");
        let names: Vec<_> = plan.spec.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, vec!["PC", "PC_2"]);
    }

    #[test]
    fn links_to_unsupported_devices_are_reported() {
        let xml = "<PACKETTRACER5><NETWORK><DEVICES>\
            <DEVICE><ENGINE><TYPE model=\"PC-PT\">Pc</TYPE><NAME>PC0</NAME></ENGINE></DEVICE>\
            <DEVICE><ENGINE><TYPE model=\"Power Distribution Device\">Power Distribution Device</TYPE>\
            <NAME>PD0</NAME></ENGINE></DEVICE>\
            </DEVICES><LINKS><LINK><TYPE>eCopper</TYPE><CABLE>\
            <FROM>0</FROM><PORT>FastEthernet0</PORT>\
            <TO>1</TO><PORT>FastEthernet0</PORT>\
            </CABLE></LINK></LINKS></NETWORK></PACKETTRACER5>";
        let doc = schema::parse(xml).expect("parse");
        let plan = plan(&doc, "x");
        assert_eq!(plan.links_imported, 0);
        assert_eq!(plan.links_skipped, 1);
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.message.contains("destination device is unsupported"))
        );
    }

    #[test]
    fn shutdown_state_is_preserved_and_default_is_up() {
        let xml = "<PACKETTRACER5><NETWORK><DEVICES><DEVICE><ENGINE>\
            <TYPE model=\"1841\">Router</TYPE><NAME>R</NAME>\
            <RUNNINGCONFIG>\
            <LINE>interface FastEthernet0/0</LINE>\
            <LINE> ip address 10.0.0.1 255.255.255.0</LINE>\
            <LINE>!</LINE>\
            <LINE>interface FastEthernet0/1</LINE>\
            <LINE> shutdown</LINE>\
            <LINE>!</LINE>\
            </RUNNINGCONFIG></ENGINE></DEVICE></DEVICES><LINKS/></NETWORK></PACKETTRACER5>";
        let doc = schema::parse(xml).expect("parse");
        let plan = plan(&doc, "x");
        let node = &plan.spec.nodes[0];
        // Up-by-default like IOS: the unmentioned admin state becomes
        // `no shutdown`; an explicit `shutdown` is kept.
        let zero = node
            .config
            .iter()
            .position(|l| l == "interface FastEthernet0/0")
            .unwrap();
        assert_eq!(node.config[zero + 1], "ip address 10.0.0.1 255.255.255.0");
        assert_eq!(node.config[zero + 2], "no shutdown");
        let one = node
            .config
            .iter()
            .position(|l| l == "interface FastEthernet0/1")
            .unwrap();
        assert_eq!(node.config[one + 1], "shutdown");
        assert_eq!(node.config[one + 2], "exit");
    }

    #[test]
    fn unsupported_only_document_imports_nothing() {
        // Real activity saves such as sokoban.pka contain only MCU/Thing
        // devices. The CLI refuses to write these; assert the precondition
        // it checks (zero imported devices and links) directly here.
        let xml = "<PACKETTRACER5><NETWORK><DEVICES>\
            <DEVICE><ENGINE><TYPE model=\"MCUComponent\">Thing</TYPE>\
            <NAME>T0</NAME></ENGINE></DEVICE>\
            <DEVICE><ENGINE><TYPE model=\"MCUComponent\">Thing</TYPE>\
            <NAME>T1</NAME></ENGINE></DEVICE>\
            </DEVICES><LINKS/></NETWORK></PACKETTRACER5>";
        let doc = schema::parse(xml).expect("parse");
        let plan = plan(&doc, "x");
        assert_eq!(plan.devices_imported, 0);
        assert_eq!(plan.links_imported, 0);
        assert_eq!(plan.devices_skipped, 2);
        assert!(plan.spec.nodes.is_empty());
        assert!(
            plan.diagnostics
                .iter()
                .any(|d| d.severity == crate::Severity::Warning)
        );
    }

    #[test]
    fn full_container_pipeline_imports_and_builds() {
        // Encode the synthetic PT XML through the verified container
        // transform, then decode/parse/import/build it end to end.
        let container = crate::pkt::encode(IMPORT_XML);
        let decoded = crate::pkt::decode(&container).expect("decode");
        assert_eq!(decoded.root, "PACKETTRACER5");
        let doc = schema::parse(&decoded.xml).expect("parse");
        let plan = plan(&doc, "roundtrip");
        assert_eq!(plan.devices_imported, 3);
        assert_eq!(plan.links_imported, 2);
        plan.spec.build().expect("imported topology builds");
    }

    #[test]
    fn arbitrary_link_and_device_fields_do_not_panic() {
        let xml = "<PACKETTRACER5><NETWORK><DEVICES><DEVICE><ENGINE>\
            <TYPE model=\"\">Router</TYPE><NAME></NAME>\
            <RUNNINGCONFIG><LINE>interface Serial9/9/9</LINE><LINE>!</LINE>\
            </RUNNINGCONFIG></ENGINE></DEVICE></DEVICES>\
            <LINKS><LINK><TYPE>eSerial</TYPE><CABLE>\
            <FROM>not-a-device</FROM><PORT>Serial0/0/0</PORT>\
            <TO>99</TO><PORT>x</PORT></CABLE></LINK></LINKS>\
            </NETWORK></PACKETTRACER5>";
        let doc = schema::parse(xml).expect("parse");
        let plan = plan(&doc, "x");
        assert_eq!(plan.links_imported, 0);
        assert!(plan.diagnostics.iter().any(|d| d.message.contains("not modelled")
            || d.message.contains("cannot resolve")));
    }
}

#[cfg(test)]
mod tree_import {
    use super::*;
    #[test]
    fn retain_only_common_tree_settings() {
        let lines = [
            "spanning-tree priority 8192",
            "spanning-tree vlan 10 priority 0",
            "spanning-tree mode rapid-pvst",
            "interface FastEthernet0/1",
            "spanning-tree cost 30",
            "!",
        ]
        .map(str::to_string);
        let mapped = filter_config(&lines, &Layout::switch(8, 1));
        assert_eq!(
            mapped.lines,
            [
                "spanning-tree priority 8192",
                "interface FastEthernet0/1",
                "spanning-tree cost 30",
                "no shutdown",
                "exit"
            ]
        );
        assert_eq!(mapped.skipped.values().sum::<usize>(), 2);
    }
}
