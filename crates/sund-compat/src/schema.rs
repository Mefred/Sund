//! Reader for the decrypted `<PACKETTRACER5>` XML document.
//!
//! Only the parts of the schema that describe user-authored topology are
//! modelled here: devices (model id, name, ports, IOS configuration) and
//! links. Activity/assessment data, graphics, and embedded media are
//! ignored. The tag paths used here were observed on shipped saves and are
//! documented in `docs/compatibility/pkt-xml-schema.md`.
//!
//! Parsing never panics on malformed input; structural problems are
//! returned as [`SchemaError`] or recorded as [`Diagnostic`] entries so the
//! caller can report exactly what was skipped.

use std::fmt;
use std::net::Ipv4Addr;

pub use crate::Diagnostic;

/// Errors from reading the decrypted XML document.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    /// The XML is not well formed.
    #[error("XML parse error: {0}")]
    Xml(String),
    /// The root element is not a Packet Tracer document.
    #[error("unexpected root element <{0}> (expected PACKETTRACER5)")]
    Root(String),
}

/// A parsed Packet Tracer save document.
#[derive(Debug, Clone, PartialEq)]
pub struct PtDocument {
    /// True when the XML came from a `<PACKETTRACER5_ACTIVITY>` wrapper.
    /// Only the embedded topology is read; assessment logic is ignored.
    pub is_activity: bool,
    /// `<VERSION>` text, e.g. `9.0.0.0000`.
    pub version: Option<String>,
    /// Devices in `<NETWORK>/<DEVICES>` order (links index into this list
    /// on older saves).
    pub devices: Vec<PtDevice>,
    /// Links in `<NETWORK>/<LINKS>` order.
    pub links: Vec<PtLink>,
    /// Non-fatal structural problems found while reading.
    pub diagnostics: Vec<Diagnostic>,
}

/// One `<DEVICE>`.
#[derive(Debug, Clone, PartialEq)]
pub struct PtDevice {
    /// `<ENGINE>/<NAME>`.
    pub name: String,
    /// `<ENGINE>/<TYPE model="…">` model id (e.g. `1841`, `2960-24TT`).
    pub model: String,
    /// `<ENGINE>/<TYPE>` text (e.g. `Router`, `Switch`, `Pc`).
    pub class: String,
    /// `<ENGINE>/<POWER>`.
    pub power: bool,
    /// `<ENGINE>/<SAVE_REF_ID>` (9.x links refer to this).
    pub save_ref_id: Option<String>,
    /// Physical ports collected from `<ENGINE>//<PORT>`.
    pub ports: Vec<PtPort>,
    /// `<ENGINE>/<RUNNINGCONFIG>/<LINE>` non-empty lines.
    pub running_config: Vec<String>,
    /// `<ENGINE>/<STARTUPCONFIG>/<LINE>` non-empty lines.
    pub startup_config: Vec<String>,
    /// Logical workspace position (`<WORKSPACE>/<LOGICAL>/<X|Y>`).
    pub x: Option<f64>,
    /// Logical workspace position.
    pub y: Option<f64>,
}

/// One physical port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtPort {
    /// Port `<TYPE>` (e.g. `eCopperFastEthernet`, `eSmartSerial`).
    pub kind: String,
    /// Optional `<NAME>` if the save includes one.
    pub name: Option<String>,
    /// `<MACADDRESS>` exactly as stored (Cisco dotted notation).
    pub mac: Option<String>,
    /// `<IP>` if parseable.
    pub ip: Option<Ipv4Addr>,
    /// `<SUBNET>` if parseable.
    pub mask: Option<Ipv4Addr>,
    /// `<PORT_GATEWAY>` if parseable.
    pub gateway: Option<Ipv4Addr>,
    /// `<DESCRIPTION>`.
    pub description: Option<String>,
    /// `<BANDWIDTH>` in kbit/s, if present.
    pub bandwidth_kbps: Option<u64>,
    /// `<POWER>` (physical link state as saved).
    pub up: bool,
}

/// One link between two device ports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtLink {
    /// Outer `<TYPE>` (e.g. `eCopper`, `eSerial`).
    pub kind: String,
    /// Cable `<TYPE>` (e.g. `eStraightThrough`, `eCrossOver`).
    pub cable: Option<String>,
    /// Raw device reference from `<FROM>`: a decimal index on older saves,
    /// `save-ref-id:…` on 9.x saves.
    pub from_device: String,
    /// `<PORT>` following `<FROM>`.
    pub from_port: String,
    /// Raw device reference from `<TO>`.
    pub to_device: String,
    /// `<PORT>` following `<TO>`.
    pub to_port: String,
}

impl PtDocument {
    /// Resolves a raw device reference (`3` or `save-ref-id:…`) to a
    /// device index.
    pub fn resolve_device(&self, raw: &str) -> Option<usize> {
        let raw = raw.trim();
        if let Ok(index) = raw.parse::<usize>() {
            if index < self.devices.len() {
                return Some(index);
            }
        }
        self.devices.iter().position(|d| {
            d.save_ref_id
                .as_deref()
                .map(|id| id == raw)
                .unwrap_or(false)
        })
    }
}

/// Parses a decrypted save document.
pub fn parse(xml: &str) -> Result<PtDocument, SchemaError> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| SchemaError::Xml(e.to_string()))?;
    let root = doc.root_element();
    let root_name = root.tag_name().name();
    if root_name != "PACKETTRACER5" && root_name != "PACKETTRACER5_ACTIVITY" {
        return Err(SchemaError::Root(root_name.to_string()));
    }

    let mut diagnostics = Vec::new();
    let is_activity = root_name == "PACKETTRACER5_ACTIVITY";

    // Activity saves wrap one or more <PACKETTRACER5> topology sections in
    // an assessment document. Use the first section that actually contains
    // a network; later sections are embedded snapshots and are ignored.
    let (source, is_activity) = if is_activity {
        let candidate = root.descendants().find(|n| {
            n.is_element()
                && n.tag_name().name() == "PACKETTRACER5"
                && child(*n, "NETWORK").is_some()
        });
        let Some(candidate) = candidate else {
            diagnostics.push(Diagnostic::warning(
                "ACTIVITY",
                "activity document has no embedded <PACKETTRACER5>/<NETWORK> section",
            ));
            return Ok(PtDocument {
                is_activity,
                version: child_text(root, "VERSION").filter(|v| !v.is_empty()),
                devices: Vec::new(),
                links: Vec::new(),
                diagnostics,
            });
        };
        diagnostics.push(Diagnostic::info(
            "ACTIVITY",
            "assessment data is not imported; only the embedded topology is mapped",
        ));
        (candidate, true)
    } else {
        (root, false)
    };

    let version = child_text(source, "VERSION").filter(|v| !v.is_empty());
    let mut devices = Vec::new();
    let mut links = Vec::new();

    let network = child(source, "NETWORK");
    let Some(network) = network else {
        diagnostics.push(Diagnostic::warning(
            "NETWORK",
            "document has no <NETWORK> section",
        ));
        return Ok(PtDocument {
            is_activity,
            version,
            devices,
            links,
            diagnostics,
        });
    };

    if let Some(devices_node) = child(network, "DEVICES") {
        for node in element_children(devices_node, "DEVICE") {
            devices.push(parse_device(node, &mut diagnostics));
        }
    } else {
        diagnostics.push(Diagnostic::warning("NETWORK", "no <DEVICES> section"));
    }

    if let Some(links_node) = child(network, "LINKS") {
        for node in element_children(links_node, "LINK") {
            match parse_link(node) {
                Some(link) => links.push(link),
                None => diagnostics.push(Diagnostic::warning(
                    "LINK",
                    "link has no resolvable endpoints",
                )),
            }
        }
    }

    Ok(PtDocument {
        is_activity,
        version,
        devices,
        links,
        diagnostics,
    })
}

fn parse_device(node: roxmltree::Node<'_, '_>, diagnostics: &mut Vec<Diagnostic>) -> PtDevice {
    let engine = child(node, "ENGINE");
    let (name, model, class, power, save_ref_id, ports, running_config, startup_config) =
        if let Some(engine) = engine {
            let name = child_text(engine, "NAME").unwrap_or_default();
            let ty = child(engine, "TYPE");
            let model = ty
                .and_then(|t| t.attribute("model"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let class = ty
                .and_then(|t| t.text())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let power = child_text(engine, "POWER")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(true);
            let save_ref = child_text(engine, "SAVE_REF_ID").filter(|v| !v.is_empty());
            let ports = engine
                .descendants()
                .filter(|n| n.is_element() && n.tag_name().name() == "PORT")
                .map(parse_port)
                .collect();
            let running = config_lines(engine, "RUNNINGCONFIG");
            let startup = config_lines(engine, "STARTUPCONFIG");
            (name, model, class, power, save_ref, ports, running, startup)
        } else {
            diagnostics.push(Diagnostic::warning(
                "DEVICE",
                "device has no <ENGINE> section",
            ));
            (
                String::new(),
                String::new(),
                String::new(),
                true,
                None,
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
        };

    let workspace = child(node, "WORKSPACE");
    let logical = workspace.and_then(|w| child(w, "LOGICAL"));
    let x = logical.and_then(|l| child_text(l, "X")).and_then(parse_f64);
    let y = logical.and_then(|l| child_text(l, "Y")).and_then(parse_f64);

    if name.is_empty() {
        diagnostics.push(Diagnostic::warning(
            "DEVICE",
            format!("device (model '{model}') has no name; using a generated name"),
        ));
    }

    PtDevice {
        name,
        model,
        class,
        power,
        save_ref_id,
        ports,
        running_config,
        startup_config,
        x,
        y,
    }
}

fn parse_port(node: roxmltree::Node<'_, '_>) -> PtPort {
    PtPort {
        kind: child_text(node, "TYPE").unwrap_or_default(),
        name: child_text(node, "NAME").filter(|v| !v.is_empty()),
        mac: child_text(node, "MACADDRESS").filter(|v| !v.is_empty()),
        ip: child_text(node, "IP").and_then(|v| v.parse().ok()),
        mask: child_text(node, "SUBNET").and_then(|v| v.parse().ok()),
        gateway: child_text(node, "PORT_GATEWAY").and_then(|v| v.parse().ok()),
        description: child_text(node, "DESCRIPTION").filter(|v| !v.is_empty()),
        bandwidth_kbps: child_text(node, "BANDWIDTH").and_then(|v| v.parse().ok()),
        up: child_text(node, "POWER")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(true),
    }
}

fn parse_link(node: roxmltree::Node<'_, '_>) -> Option<PtLink> {
    let kind = child_text(node, "TYPE").unwrap_or_default();
    let cables: Vec<_> = element_children(node, "CABLE").collect();
    let cable = cables.first().copied()?;
    let cable_type = child_text(cable, "TYPE").filter(|v| !v.is_empty());

    let mut from_device = None;
    let mut from_port = None;
    let mut to_device = None;
    let mut to_port = None;

    for c in cable.children().filter(|n| n.is_element()) {
        match c.tag_name().name() {
            "FROM" => from_device = Some(text(c)),
            "TO" => to_device = Some(text(c)),
            "PORT" => {
                let port = text(c);
                // The schema pairs the first PORT with FROM and the second
                // with TO, in document order.
                if from_device.is_some() && from_port.is_none() {
                    from_port = Some(port);
                } else if to_device.is_some() && to_port.is_none() {
                    to_port = Some(port);
                }
            }
            _ => {}
        }
    }

    Some(PtLink {
        kind,
        cable: cable_type,
        from_device: from_device.filter(|d| !d.is_empty())?,
        from_port: from_port.filter(|p| !p.is_empty())?,
        to_device: to_device.filter(|d| !d.is_empty())?,
        to_port: to_port.filter(|p| !p.is_empty())?,
    })
}

// ---------------------------------------------------------------------------
// XML helpers
// ---------------------------------------------------------------------------

fn child<'a, 'i>(node: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

fn child_text(node: roxmltree::Node<'_, '_>, name: &str) -> Option<String> {
    child(node, name).map(text)
}

fn text(node: roxmltree::Node<'_, '_>) -> String {
    node.text().unwrap_or("").trim().to_string()
}

fn element_children<'a, 'i>(
    node: roxmltree::Node<'a, 'i>,
    name: &'a str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'i>> {
    node.children()
        .filter(move |n| n.is_element() && n.tag_name().name() == name)
}

fn config_lines(node: roxmltree::Node<'_, '_>, name: &str) -> Vec<String> {
    let Some(config) = child(node, name) else {
        return Vec::new();
    };
    config
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "LINE")
        .map(text)
        .filter(|line| !line.is_empty())
        .collect()
}

fn parse_f64(text: String) -> Option<f64> {
    text.parse().ok()
}

impl fmt::Display for PtDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}, {})", self.name, self.model, self.class)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<PACKETTRACER5>
 <VERSION>9.0.0.0000</VERSION>
 <NETWORK>
  <DEVICES>
   <DEVICE>
    <ENGINE>
     <TYPE model="1841" customModel="">Router</TYPE>
     <NAME translate="true">Router0</NAME>
     <POWER>true</POWER>
     <MODULE>
      <SLOT><MODULE>
       <PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER>
        <MACADDRESS>00D0.BC74.6601</MACADDRESS>
        <IP>10.0.0.1</IP><SUBNET>255.255.255.0</SUBNET>
        <PORT_GATEWAY></PORT_GATEWAY></PORT>
      </MODULE></SLOT>
     </MODULE>
     <RUNNINGCONFIG>
      <LINE>hostname Router0</LINE>
      <LINE>interface FastEthernet0/0</LINE>
      <LINE> ip address 10.0.0.1 255.255.255.0</LINE>
      <LINE>!</LINE>
      <LINE>end</LINE>
     </RUNNINGCONFIG>
     <SAVE_REF_ID>save-ref-id:42</SAVE_REF_ID>
    </ENGINE>
    <WORKSPACE><LOGICAL><X>120.5</X><Y>80</Y></LOGICAL></WORKSPACE>
   </DEVICE>
   <DEVICE>
    <ENGINE>
     <TYPE model="PC-PT">Pc</TYPE>
     <NAME>PC0</NAME>
     <PORT><TYPE>eCopperFastEthernet</TYPE><POWER>true</POWER>
      <IP>10.0.0.2</IP><SUBNET>255.255.255.0</SUBNET>
      <PORT_GATEWAY>10.0.0.1</PORT_GATEWAY></PORT>
    </ENGINE>
   </DEVICE>
  </DEVICES>
  <LINKS>
   <LINK>
    <TYPE>eCopper</TYPE>
    <CABLE>
     <FROM>save-ref-id:42</FROM><PORT>FastEthernet0/0</PORT>
     <TO>1</TO><PORT>FastEthernet0</PORT>
     <TYPE>eStraightThrough</TYPE>
    </CABLE>
   </LINK>
  </LINKS>
 </NETWORK>
</PACKETTRACER5>"#;

    #[test]
    fn parses_devices_ports_and_config() {
        let doc = parse(SAMPLE).expect("parse");
        assert_eq!(doc.version.as_deref(), Some("9.0.0.0000"));
        assert_eq!(doc.devices.len(), 2);

        let r = &doc.devices[0];
        assert_eq!(r.name, "Router0");
        assert_eq!(r.model, "1841");
        assert_eq!(r.class, "Router");
        assert_eq!(r.save_ref_id.as_deref(), Some("save-ref-id:42"));
        assert_eq!(r.ports.len(), 1);
        assert_eq!(r.ports[0].ip, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(r.ports[0].mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
        assert_eq!(r.running_config.len(), 5);
        assert_eq!(r.x, Some(120.5));
        assert_eq!(r.y, Some(80.0));

        let pc = &doc.devices[1];
        assert_eq!(pc.name, "PC0");
        assert_eq!(pc.class, "Pc");
        assert_eq!(pc.ports[0].gateway, Some(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn resolves_index_and_save_ref_endpoints() {
        let doc = parse(SAMPLE).expect("parse");
        let link = &doc.links[0];
        assert_eq!(doc.resolve_device(&link.from_device), Some(0));
        assert_eq!(doc.resolve_device(&link.to_device), Some(1));
        assert_eq!(link.from_port, "FastEthernet0/0");
        assert_eq!(link.to_port, "FastEthernet0");
        assert_eq!(link.cable.as_deref(), Some("eStraightThrough"));
    }

    #[test]
    fn rejects_non_pt_root() {
        let err = parse("<NETWORK/>").unwrap_err();
        assert!(matches!(err, SchemaError::Root(_)));
    }

    #[test]
    fn rejects_malformed_xml() {
        assert!(matches!(parse("<PACKETTRACER5>"), Err(SchemaError::Xml(_))));
    }

    #[test]
    fn tolerant_of_missing_sections() {
        let doc = parse("<PACKETTRACER5><NETWORK/></PACKETTRACER5>").expect("parse");
        assert!(doc.devices.is_empty());
        assert!(doc.links.is_empty());
        assert!(!doc.diagnostics.is_empty());
    }

    #[test]
    fn activity_wrapper_finds_embedded_topology() {
        let xml = "<PACKETTRACER5_ACTIVITY><VERSION>9.0.0.0000</VERSION>\
            <ACTIVITY><SCRIPT_MODULE/></ACTIVITY>\
            <PACKETTRACER5><VERSION>9.0.0.0000</VERSION><NETWORK>\
            <DEVICES><DEVICE><ENGINE><TYPE model=\"PC-PT\">Pc</TYPE>\
            <NAME>PC0</NAME></ENGINE></DEVICE></DEVICES>\
            <LINKS/></NETWORK></PACKETTRACER5>\
            </PACKETTRACER5_ACTIVITY>";
        let doc = parse(xml).expect("parse");
        assert!(doc.is_activity);
        assert_eq!(doc.devices.len(), 1);
        assert_eq!(doc.devices[0].name, "PC0");
        assert!(doc
            .diagnostics
            .iter()
            .any(|d| d.message.contains("assessment data is not imported")));
    }

    #[test]
    fn activity_without_network_is_empty_and_diagnosed() {
        let doc = parse("<PACKETTRACER5_ACTIVITY><ACTIVITY/></PACKETTRACER5_ACTIVITY>")
            .expect("parse");
        assert!(doc.is_activity);
        assert!(doc.devices.is_empty());
        assert!(doc.diagnostics.iter().any(|d| d.message.contains("no embedded")));
    }

    #[test]
    fn link_without_endpoints_is_dropped() {
        let xml = "<PACKETTRACER5><NETWORK><DEVICES/><LINKS><LINK><TYPE>eCopper</TYPE>\
                   <CABLE><TYPE>eCrossOver</TYPE></CABLE></LINK></LINKS></NETWORK></PACKETTRACER5>";
        let doc = parse(xml).expect("parse");
        assert!(doc.links.is_empty());
        assert!(!doc.diagnostics.is_empty());
    }
}
