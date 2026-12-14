//! Packet Tracer file format compatibility layer (phase 1: inspection).
//!
//! This crate detects Packet Tracer files, decrypts the save transport
//! (Twofish-EAX between two XOR obfuscation passes, wrapping a Qt
//! `qCompress` stream) and reports what it found, honestly. Mapping the
//! recovered `<PACKETTRACER5>` XML onto Sund's native topology model
//! (import) is not implemented yet, so callers still get a structured
//! report instead of silent failure. Detection is based on byte-level
//! inspection of files shipped with Packet Tracer (documented in
//! `docs/compatibility/pkt-format.md`).
//!
//! No licensing, authentication, or assessment controls are bypassed by
//! anything in this crate.

use std::fmt;

pub mod pkt;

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
    let looks_xml = bytes.starts_with(b"<?xml") || bytes.starts_with(b"<PT") || bytes.starts_with(b"<!--");

    let (decrypted_xml, xml_root, pt_version, decrypt_note) = if looks_zip {
        (false, None, None, None)
    } else {
        match pkt::decode(bytes) {
            Ok(decoded) => {
                let note = format!(
                    "decrypted to XML (root <{}>{})",
                    decoded.root,
                    decoded
                        .version
                        .as_deref()
                        .map(|v| format!(", version {v}"))
                        .unwrap_or_default()
                );
                (true, Some(decoded.root), decoded.version, Some(note))
            }
            Err(err) => (false, None, None, Some(format!("container not decoded: {err}"))),
        }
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
        // Honest status: the transport is decoded, but mapping the XML to
        // Sund's topology model (import) is not implemented yet.
        import_supported: false,
        note: if looks_zip {
            "ZIP container detected; member extraction is planned but not implemented".to_string()
        } else if decrypted_xml {
            format!(
                "{}; topology schema mapping is not implemented yet",
                decrypt_note.unwrap_or_default()
            )
        } else if looks_xml {
            "XML detected; schema mapping is planned but not implemented".to_string()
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
