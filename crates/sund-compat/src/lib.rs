//! Packet Tracer file format compatibility layer.
//!
//! This crate detects Packet Tracer files, decrypts the save transport
//! (Twofish-EAX between two XOR obfuscation passes, wrapping a Qt
//! `qCompress` stream) and reports what it found, honestly. The recovered
//! `<PACKETTRACER5>` XML can be mapped onto Sund's native topology model
//! for a documented subset of devices and configuration; everything else
//! is reported through structured diagnostics instead of being silently
//! dropped. Detection is based on byte-level inspection of files shipped
//! with Packet Tracer (documented in `docs/compatibility/pkt-format.md`).
//!
//! No licensing, authentication, or assessment controls are bypassed by
//! anything in this crate.

use std::fmt;

pub mod import;
pub mod pkt;
pub mod schema;

/// Importance of an import/parse diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational: something was intentionally skipped.
    Info,
    /// Warning: a feature was dropped that may matter for fidelity.
    Warning,
    /// Error: the item could not be represented at all.
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        })
    }
}

/// A structured note about something skipped or approximated during import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// How severe the omission is.
    pub severity: Severity,
    /// Where it occurred (device name, link, section).
    pub context: String,
    /// Human-readable explanation.
    pub message: String,
}

impl Diagnostic {
    /// Informational diagnostic.
    pub fn info(context: impl Into<String>, message: impl Into<String>) -> Self {
        Diagnostic {
            severity: Severity::Info,
            context: context.into(),
            message: message.into(),
        }
    }

    /// Warning diagnostic.
    pub fn warning(context: impl Into<String>, message: impl Into<String>) -> Self {
        Diagnostic {
            severity: Severity::Warning,
            context: context.into(),
            message: message.into(),
        }
    }

    /// Error diagnostic.
    pub fn error(context: impl Into<String>, message: impl Into<String>) -> Self {
        Diagnostic {
            severity: Severity::Error,
            context: context.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: {}", self.severity, self.context, self.message)
    }
}

/// What kind of Packet Tracer file was identified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktFlavor {
    /// Packet Tracer topology (.pkt).
    Pkt,
    /// Packet Tracer activity (.pka).
    Pka,
    /// Packet Tracer compressed (.pkz, zip container).
    Pkz,
    /// Device template (.ptd).
    Ptd,
}

impl PktFlavor {
    /// Canonical extension for the flavor.
    pub const fn extension(self) -> &'static str {
        match self {
            PktFlavor::Pkt => "pkt",
            PktFlavor::Pka => "pka",
            PktFlavor::Pkz => "pkz",
            PktFlavor::Ptd => "ptd",
        }
    }
}

/// Result of inspecting a candidate Packet Tracer file.
#[derive(Debug, Clone)]
pub struct InspectReport {
    /// Flavor detected from the extension or content.
    pub flavor: Option<PktFlavor>,
    /// First bytes of the file, hex-encoded (bounded).
    pub leading_bytes_hex: String,
    /// Printable ASCII prefix of the file, if any (bounded to 64 chars).
    pub ascii_prefix: String,
    /// File size in bytes.
    pub size_bytes: u64,
    /// Whether the file looks like a ZIP container ("PK\x03\x04").
    pub looks_zip: bool,
    /// Whether the file looks like plain XML (`<?xml` or `<PT`).
    pub looks_xml: bool,
    /// Whether the container was successfully decrypted to XML.
    pub decrypted_xml: bool,
    /// Root element of the decoded XML, if decryption succeeded.
    pub xml_root: Option<String>,
    /// Packet Tracer `<VERSION>` of the decoded XML, if present.
    pub pt_version: Option<String>,
    /// Number of devices found in the decoded XML, if parsed.
    pub pt_devices: Option<usize>,
    /// Number of links found in the decoded XML, if parsed.
    pub pt_links: Option<usize>,
    /// Number of import diagnostics produced by a trial mapping.
    pub import_diagnostics: Option<usize>,
    /// True when decoded XML is an activity wrapper; only its topology is read.
    pub pt_activity: bool,
    /// Honest assessment of import support in this build.
    pub import_supported: bool,
    /// Why import is (not yet) possible.
    pub note: String,
}

impl fmt::Display for InspectReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let flavor = self
            .flavor
            .map(|f| f.extension().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        write!(
            f,
            "Packet Tracer file ({}): {} bytes, zip={}, xml={}, decrypted={}",
            flavor, self.size_bytes, self.looks_zip, self.looks_xml, self.decrypted_xml
        )?;
        if let Some(root) = &self.xml_root {
            write!(f, ", root=<{}>", root)?;
        }
        if let Some(v) = &self.pt_version {
            write!(f, ", version={v}")?;
        }
        Ok(())
    }
}

/// Inspects a file's bytes and reports what can be determined without
/// proprietary code. Never panics on arbitrary input.
pub fn inspect(path: &str, bytes: &[u8]) -> InspectReport {
    let flavor = path
        .rsplit('.')
        .next()
        .map(|ext| match ext.to_ascii_lowercase().as_str() {
            "pkt" => Some(PktFlavor::Pkt),
            "pka" => Some(PktFlavor::Pka),
            "pkz" => Some(PktFlavor::Pkz),
            "ptd" => Some(PktFlavor::Ptd),
            _ => None,
        })
        .flatten();

    let leading: Vec<u8> = bytes.iter().take(16).copied().collect();
    let leading_hex: String = leading
        .iter()
        .map(|b| format!("{b:02x} "))
        .collect::<String>()
        .trim()
        .to_string();

    let ascii: String = bytes
        .iter()
        .take(64)
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            }
        })
        .collect();

    let looks_zip = bytes.starts_with(b"PK\x03\x04");
    let looks_xml =
        bytes.starts_with(b"<?xml") || bytes.starts_with(b"<PT") || bytes.starts_with(b"<!--");

    let decoded = if looks_zip {
        None
    } else {
        pkt::decode(bytes).ok()
    };
    let (decrypted_xml, xml_root, pt_version, decrypt_note) = match &decoded {
        Some(decoded) => {
            let note = format!(
                "decrypted to XML (root <{}>{})",
                decoded.root,
                decoded
                    .version
                    .as_deref()
                    .map(|v| format!(", version {v}"))
                    .unwrap_or_default()
            );
            (
                true,
                Some(decoded.root.clone()),
                decoded.version.clone(),
                Some(note),
            )
        }
        None => {
            let note = if looks_zip {
                None
            } else {
                Some(format!(
                    "container not decoded: {}",
                    pkt::decode(bytes)
                        .err()
                        .map(|e| e.to_string())
                        .unwrap_or_default()
                ))
            };
            (false, None, None, note)
        }
    };

    // If the transport decoded, try the schema reader and a trial import so
    // the report can state real device/link counts and diagnostic counts.
    let (pt_devices, pt_links, import_diagnostics, import_note, pt_activity) =
        if let Some(decoded) = &decoded {
            match schema::parse(&decoded.xml) {
                Ok(doc) => {
                    let plan = import::plan(&doc, "inspect");
                    let note = format!(
                        "{} device(s), {} link(s) recognized; {} device(s) and {} link(s) not represented",
                        plan.devices_imported,
                        plan.links_imported,
                        plan.devices_skipped,
                        plan.links_skipped
                    );
                    (
                        Some(doc.devices.len()),
                        Some(doc.links.len()),
                        Some(plan.diagnostics.len()),
                        Some(note),
                        doc.is_activity,
                    )
                }
                Err(_) => (None, None, None, None, false),
            }
        } else {
            (None, None, None, None, false)
        };

    InspectReport {
        flavor,
        leading_bytes_hex: leading_hex,
        ascii_prefix: ascii,
        size_bytes: bytes.len() as u64,
        looks_zip,
        looks_xml,
        decrypted_xml,
        xml_root,
        pt_version,
        pt_devices,
        pt_links,
        import_diagnostics,
        pt_activity,
        // Partial topology import is implemented for the supported subset;
        // the note and diagnostics state what is not represented.
        import_supported: decrypted_xml,
        note: if looks_zip {
            "ZIP container detected; member extraction is planned but not implemented".to_string()
        } else if decrypted_xml {
            let activity_note = if pt_activity {
                "; assessment data ignored; topology only"
            } else {
                ""
            };
            format!(
                "{}; {}{}",
                decrypt_note.unwrap_or_default(),
                import_note.unwrap_or_else(|| "topology mapping failed".to_string()),
                activity_note
            )
        } else if looks_xml {
            "XML detected; use the import command to map it".to_string()
        } else {
            decrypt_note.unwrap_or_else(|| {
                "encrypted container; format mapping is under investigation".to_string()
            })
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_zip_container() {
        let report = inspect("lab.pkt", b"PK\x03\x04rest-of-zip");
        assert!(report.looks_zip);
        assert_eq!(report.flavor, Some(PktFlavor::Pkt));
        assert!(!report.import_supported);
        assert!(report.note.contains("ZIP"));
    }

    #[test]
    fn detects_xml() {
        let report = inspect("lab.pka", b"<?xml version=\"1.0\"?>");
        assert!(report.looks_xml);
        assert_eq!(report.flavor, Some(PktFlavor::Pka));
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let noise: Vec<u8> = (0..=255).collect();
        let report = inspect("weird.bin", &noise);
        assert_eq!(report.flavor, None);
        assert_eq!(report.size_bytes, 256);
    }
}
