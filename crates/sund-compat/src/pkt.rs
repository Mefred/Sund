//! Packet Tracer `.pkt`/`.pka` container transform.
//!
//! The transform was recovered from the shipped Packet Tracer 9.0.1 binary
//! and validated end to end against shipped sample files; see
//! `docs/compatibility/pkt-format.md` for the provenance and evidence.
//!
//! On disk (with `n = file length`, `N = length of the inner qCompress
//! stream`):
//!
//! ```text
//! file[n-1-i] = cipher[i] XOR ((n - n*i) mod 256)      # outer obfuscation
//! cipher      = Twofish-EAX(inner)                     # ciphertext || tag
//! inner[i]    = qc[i] XOR ((N - i) mod 256)            # inner XOR
//! qc          = qCompress(xml)                         # BE length || zlib
//! ```
//!
//! Twofish-EAX uses a 16-byte key of `0x89` and a 16-byte nonce of `0x10`;
//! the EAX tag is standard (N = CMAC(0^16 || nonce), H = CMAC(0..01),
//! C' = CMAC(0..02 || ciphertext), tag = N XOR H XOR C').
//!
//! This module performs only the transport transform. Mapping the decrypted
//! `<PACKETTRACER5>` XML onto Sund's native topology model is separate work
//! and is not implemented here.

use cipher::{BlockEncrypt, KeyInit};
use cmac::Mac;

/// Repeated-byte Twofish key used for save-file transport.
pub const PT_SAVE_KEY_BYTE: u8 = 0x89;
/// Repeated-byte EAX nonce used for save-file transport.
pub const PT_SAVE_IV_BYTE: u8 = 0x10;
/// EAX authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

/// Errors produced while decoding a Packet Tracer container.
#[derive(Debug, thiserror::Error)]
pub enum PktError {
    /// The input is shorter than the minimum container size.
    #[error("input too short to be a Packet Tracer container")]
    TooShort,
    /// The EAX tag did not verify: wrong key/format, or the file is corrupt.
    #[error("EAX tag mismatch (corrupt file or unsupported container variant)")]
    TagMismatch,
    /// The qCompress length prefix is malformed.
    #[error("qCompress length prefix is invalid")]
    BadLength,
    /// zlib inflation failed.
    #[error("zlib inflate failed: {0}")]
    Inflate(String),
    /// The inflated payload is not valid UTF-8.
    #[error("decoded payload is not valid UTF-8")]
    NotUtf8,
}

/// A decoded Packet Tracer document (still XML, not yet mapped to Sund).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPkt {
    /// Full decoded XML document.
    pub xml: String,
    /// Root element name (for example `PACKETTRACER5`).
    pub root: String,
    /// `<VERSION>` text if present.
    pub version: Option<String>,
}

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

fn cmac_twofish(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <cmac::Cmac<twofish::Twofish> as Mac>::new_from_slice(key)
        .expect("16-byte Twofish key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn twofish_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = twofish::Twofish::new_from_slice(key).expect("16-byte Twofish key");
    let mut b = cipher::Block::<twofish::Twofish>::default();
    b.copy_from_slice(block);
    cipher.encrypt_block(&mut b);
    b.into()
}

fn inc_be(counter: &mut [u8; 16]) {
    for byte in counter.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

/// Computes the initial CTR block N and the header MAC H for a nonce.
fn eax_prefix(key: &[u8; 16], nonce: &[u8; 16]) -> ([u8; 16], [u8; 16]) {
    let mut buf = Vec::with_capacity(32);
    buf.extend_from_slice(&[0u8; 16]);
    buf.extend_from_slice(nonce);
    let n = cmac_twofish(key, &buf);

    let mut header = [0u8; 16];
    header[15] = 1;
    let h = cmac_twofish(key, &header);
    (n, h)
}

fn ctr_xor(key: &[u8; 16], initial: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut counter = *initial;
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let keystream = twofish_block(key, &counter);
        for (i, byte) in chunk.iter().enumerate() {
            out.push(byte ^ keystream[i]);
        }
        inc_be(&mut counter);
    }
    out
}

fn eax_tag(key: &[u8; 16], nonce: &[u8; 16], ciphertext: &[u8]) -> [u8; 16] {
    let (n, h) = eax_prefix(key, nonce);
    let mut msg = [0u8; 16];
    msg[15] = 2;
    let mut buf = Vec::with_capacity(16 + ciphertext.len());
    buf.extend_from_slice(&msg);
    buf.extend_from_slice(ciphertext);
    let c = cmac_twofish(key, &buf);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = n[i] ^ h[i] ^ c[i];
    }
    tag
}

/// Encrypts `plaintext` with Twofish-EAX and returns `ciphertext || tag`.
pub fn eax_encrypt(plaintext: &[u8]) -> Vec<u8> {
    let key = [PT_SAVE_KEY_BYTE; 16];
    let nonce = [PT_SAVE_IV_BYTE; 16];
    let (n, _h) = eax_prefix(&key, &nonce);
    let mut out = ctr_xor(&key, &n, plaintext);
    let tag = eax_tag(&key, &nonce, &out);
    out.extend_from_slice(&tag);
    out
}

/// Decrypts `ciphertext` with Twofish-EAX, verifying `tag`.
pub fn eax_decrypt(ciphertext: &[u8], tag: &[u8; 16]) -> Result<Vec<u8>, PktError> {
    let key = [PT_SAVE_KEY_BYTE; 16];
    let nonce = [PT_SAVE_IV_BYTE; 16];
    if eax_tag(&key, &nonce, ciphertext) != *tag {
        return Err(PktError::TagMismatch);
    }
    let (n, _h) = eax_prefix(&key, &nonce);
    Ok(ctr_xor(&key, &n, ciphertext))
}

// ---------------------------------------------------------------------------
// Outer obfuscation and inner XOR
// ---------------------------------------------------------------------------

/// Undoes the outer reverse-XOR obfuscation:
/// `out[i] = file[n-1-i] XOR ((n - n*i) mod 256)`.
pub fn undo_outer(file: &[u8]) -> Vec<u8> {
    let n = file.len() as i64;
    let mut out = vec![0u8; file.len()];
    for i in 0..n {
        let key = (n - n * i).rem_euclid(256) as u8;
        out[i as usize] = file[(n - 1 - i) as usize] ^ key;
    }
    out
}

/// Applies the outer reverse-XOR obfuscation (inverse of [`undo_outer`]).
pub fn apply_outer(cipher: &[u8]) -> Vec<u8> {
    let n = cipher.len() as i64;
    let mut out = vec![0u8; cipher.len()];
    for i in 0..n {
        let key = (n - n * i).rem_euclid(256) as u8;
        out[(n - 1 - i) as usize] = cipher[i as usize] ^ key;
    }
    out
}

/// The inner XOR loop (`XOR (N - i)`), which is its own inverse. `N` is the
/// length of the data passed in (the qCompress stream / decrypted body).
pub fn inner_xor(data: &[u8]) -> Vec<u8> {
    let n = data.len() as i64;
    data.iter()
        .enumerate()
        .map(|(i, byte)| byte ^ (((n - i as i64).rem_euclid(256)) as u8))
        .collect()
}

// ---------------------------------------------------------------------------
// qCompress / qUncompress
// ---------------------------------------------------------------------------

fn quncompress(data: &[u8]) -> Result<Vec<u8>, PktError> {
    if data.len() < 4 {
        return Err(PktError::BadLength);
    }
    let declared = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let mut out = Vec::new();
    let mut decoder = flate2::read::ZlibDecoder::new(&data[4..]);
    std::io::Read::read_to_end(&mut decoder, &mut out)
        .map_err(|e| PktError::Inflate(e.to_string()))?;
    if out.len() != declared {
        return Err(PktError::BadLength);
    }
    Ok(out)
}

fn qcompress(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(
        Vec::new(),
        flate2::Compression::default(),
    );
    std::io::Write::write_all(&mut encoder, data).expect("in-memory compressor");
    let body = encoder.finish().expect("in-memory compressor");
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

// ---------------------------------------------------------------------------
// Public encode / decode
// ---------------------------------------------------------------------------

fn looks_like_xml(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(64)];
    let trimmed = head
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &head[i..])
        .unwrap_or(head);
    trimmed.starts_with(b"<?xml")
        || trimmed.starts_with(b"<!--")
        || trimmed.starts_with(b"<PACKETTRACER")
        || trimmed.starts_with(b"<PT")
}

/// Encodes an XML document into a Packet Tracer save container.
///
/// This is the inverse of [`decode`] and exists so the transform can be
/// regression-tested and so Sund can eventually emit `.pkt` files. It does
/// not reproduce Packet Tracer's exact compressor output, only a container
/// that Packet Tracer's documented load path accepts.
pub fn encode(xml: &str) -> Vec<u8> {
    let qc = qcompress(xml.as_bytes());
    let inner = inner_xor(&qc);
    let cipher = eax_encrypt(&inner);
    apply_outer(&cipher)
}

/// Decodes a Packet Tracer container to its XML document.
///
/// Plain XML input is accepted unchanged (Packet Tracer's loader tries to
/// parse raw XML before decrypting), which keeps inspection useful for
/// already-extracted saves.
pub fn decode(bytes: &[u8]) -> Result<DecodedPkt, PktError> {
    if looks_like_xml(bytes) {
        return DecodedPkt::from_xml(String::from_utf8(bytes.to_vec()).map_err(|_| PktError::NotUtf8)?);
    }
    if bytes.len() < TAG_LEN {
        return Err(PktError::TooShort);
    }
    let cipher = undo_outer(bytes);
    let (ct, tag) = cipher.split_at(cipher.len() - TAG_LEN);
    let mut tag_arr = [0u8; TAG_LEN];
    tag_arr.copy_from_slice(tag);
    let inner = eax_decrypt(ct, &tag_arr)?;
    let qc = inner_xor(&inner);
    let xml = quncompress(&qc)?;
    DecodedPkt::from_xml(String::from_utf8(xml).map_err(|_| PktError::NotUtf8)?)
}

impl DecodedPkt {
    fn from_xml(xml: String) -> Result<Self, PktError> {
        let (root, version) = parse_metadata(&xml);
        // `root` may be empty for non-element text; callers can still use
        // `xml` directly in that case.
        Ok(Self {
            xml,
            root: root.unwrap_or_default(),
            version,
        })
    }
}

/// Minimal, allocation-light metadata extraction (no XML parser dependency).
fn parse_metadata(xml: &str) -> (Option<String>, Option<String>) {
    let root = find_root_element(xml);
    let version = xml.find("<VERSION>").and_then(|s| {
        let rest = &xml[s + "<VERSION>".len()..];
        rest.find("</VERSION>")
            .map(|e| rest[..e].trim().to_string())
    });
    (root, version)
}

fn find_root_element(xml: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            // Skip XML declarations, comments and doctypes.
            if j < bytes.len() && (bytes[j] == b'?' || bytes[j] == b'!') {
                while j < bytes.len() && bytes[j] != b'>' {
                    j += 1;
                }
                i = j + 1;
                continue;
            }
            if j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                let start = j;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric()
                        || matches!(bytes[j], b'_' | b'-' | b':'))
                {
                    j += 1;
                }
                return Some(xml[start..j].to_string());
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_XML: &str = "<PACKETTRACER5>\n <VERSION>9.0.0.0000</VERSION>\n \
        <NETWORK><DEVICES><DEVICE><ENGINE><TYPE model=\"x\">Router</TYPE>\
        </ENGINE></DEVICE></DEVICES></NETWORK>\n</PACKETTRACER5>";

    #[test]
    fn round_trip_encodes_and_decodes() {
        let bytes = encode(SAMPLE_XML);
        let decoded = decode(&bytes).expect("decode");
        assert_eq!(decoded.xml, SAMPLE_XML);
        assert_eq!(decoded.root, "PACKETTRACER5");
        assert_eq!(decoded.version.as_deref(), Some("9.0.0.0000"));
    }

    #[test]
    fn plain_xml_is_accepted() {
        let decoded = decode(SAMPLE_XML.as_bytes()).expect("decode plain");
        assert_eq!(decoded.root, "PACKETTRACER5");
        assert_eq!(decoded.xml, SAMPLE_XML);
    }

    #[test]
    fn tag_rejects_tampering() {
        let mut bytes = encode(SAMPLE_XML);
        bytes[0] ^= 0xff;
        assert!(matches!(decode(&bytes), Err(PktError::TagMismatch)));
    }

    #[test]
    fn short_input_is_rejected() {
        assert!(matches!(decode(b"short"), Err(PktError::TooShort)));
    }

    #[test]
    fn inner_xor_is_involutive() {
        let data = b"the quick brown fox jumps over the lazy dog";
        let once = inner_xor(data);
        let twice = inner_xor(&once);
        assert_eq!(&twice, data);
    }

    #[test]
    fn outer_obfuscation_round_trips() {
        let cipher: Vec<u8> = (0..200u16).map(|b| (b * 7 + 3) as u8).collect();
        let obf = apply_outer(&cipher);
        assert_eq!(undo_outer(&obf), cipher);
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let noise: Vec<u8> = (0..512u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        // Must return an error, not panic.
        assert!(decode(&noise).is_err());
    }
}
