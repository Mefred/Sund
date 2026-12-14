//! DNS wire format (RFC 1035 subset used by Sund).
//!
//! This is a pure, deterministic codec: it knows nothing about sockets,
//! timers, or devices. It supports IPv4-first `A` questions and answers,
//! NXDOMAIN replies, and decoding of name compression pointers. Encoding
//! never compresses names, which keeps output byte-for-byte deterministic.
//!
//! Deliberate limitations (documented rather than silent):
//!
//! * Names are canonicalized to lowercase ASCII; IDN/punycode is not handled.
//! * `AAAA`, `CNAME`, `MX`, and other record types are preserved as opaque
//!   `DnsRecord` values but are not interpreted by the state machine.
//! * Authority/additional sections are parsed and skipped, never emitted.
//! * EDNS0/UDP size negotiation and DNSSEC are out of scope.

use std::net::Ipv4Addr;

/// UDP port for DNS (RFC 1035).
pub const DNS_PORT: u16 = 53;
/// `A` resource record type.
pub const TYPE_A: u16 = 1;
/// Internet class.
pub const CLASS_IN: u16 = 1;

/// QR flag: response rather than query.
pub const FLAG_QR: u16 = 0x8000;
/// AA flag: authoritative answer.
pub const FLAG_AA: u16 = 0x0400;
/// RD flag: recursion desired.
pub const FLAG_RD: u16 = 0x0100;
/// RCODE mask (low four bits of the flags word).
pub const RCODE_MASK: u16 = 0x000F;
/// NXDOMAIN response code.
pub const RCODE_NXDOMAIN: u16 = 3;

const MAX_HOPS: usize = 32;

/// Errors from decoding or constructing a DNS message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnsError {
    /// The message ended in the middle of a header, name, or record.
    #[error("truncated DNS message")]
    Truncated,
    /// A domain name was malformed (empty/overlong label, bad byte, too long).
    #[error("invalid DNS name")]
    BadName,
    /// A compression pointer looped or pointed outside the message.
    #[error("invalid DNS name compression")]
    CompressionLoop,
    /// A count field was implausibly large for the message length.
    #[error("invalid DNS record count")]
    BadCount,
}

/// A validated, canonically lowercase domain name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DnsName(String);

impl DnsName {
    /// Parses and canonicalizes a name. A trailing dot is optional; the
    /// root name is `"."`.
    pub fn parse(input: impl AsRef<str>) -> Result<Self, DnsError> {
        let input = input.as_ref();
        let trimmed = input.trim_end_matches('.');
        if trimmed.is_empty() {
            return Ok(DnsName(".".to_string()));
        }
        let mut canonical = String::with_capacity(trimmed.len());
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(DnsError::BadName);
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(DnsError::BadName);
            }
            if !canonical.is_empty() {
                canonical.push('.');
            }
            canonical.push_str(&label.to_ascii_lowercase());
        }
        if canonical.len() > 253 {
            return Err(DnsError::BadName);
        }
        Ok(DnsName(canonical))
    }

    /// The root name.
    pub fn root() -> Self {
        DnsName(".".to_string())
    }

    /// Canonical name text (lowercase, no trailing dot except root).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DnsName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// QNAME.
    pub name: DnsName,
    /// QTYPE (1 = A).
    pub qtype: u16,
    /// QCLASS (1 = IN).
    pub qclass: u16,
}

impl DnsQuestion {
    /// Creates a question with explicit type and class.
    pub fn new(name: DnsName, qtype: u16, qclass: u16) -> Self {
        DnsQuestion {
            name,
            qtype,
            qclass,
        }
    }

    /// Creates an `A`/`IN` question.
    pub fn a(name: impl AsRef<str>) -> Result<Self, DnsError> {
        Ok(DnsQuestion::new(DnsName::parse(name)?, TYPE_A, CLASS_IN))
    }

    /// True if this is an IPv4 address question in the Internet class.
    pub fn is_a(&self) -> bool {
        self.qtype == TYPE_A && self.qclass == CLASS_IN
    }
}

/// A DNS resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// Owner name.
    pub name: DnsName,
    /// RR type.
    pub rtype: u16,
    /// RR class.
    pub class: u16,
    /// Time to live in seconds.
    pub ttl: u32,
    /// Raw RDATA.
    pub rdata: Vec<u8>,
}

impl DnsRecord {
    /// Creates a record with explicit fields.
    pub fn new(name: DnsName, rtype: u16, class: u16, ttl: u32, rdata: Vec<u8>) -> Self {
        DnsRecord {
            name,
            rtype,
            class,
            ttl,
            rdata,
        }
    }

    /// Creates an `A` record for an IPv4 address.
    pub fn a(name: impl AsRef<str>, ip: Ipv4Addr, ttl: u32) -> Result<Self, DnsError> {
        Ok(DnsRecord::new(
            DnsName::parse(name)?,
            TYPE_A,
            CLASS_IN,
            ttl,
            ip.octets().to_vec(),
        ))
    }

    /// IPv4 address carried by an `A` record, if well formed.
    pub fn a_ip(&self) -> Option<Ipv4Addr> {
        if self.rtype != TYPE_A || self.rdata.len() != 4 {
            return None;
        }
        Some(Ipv4Addr::new(
            self.rdata[0],
            self.rdata[1],
            self.rdata[2],
            self.rdata[3],
        ))
    }
}

/// A DNS message (query or response).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    /// Transaction identifier echoed in the reply.
    pub id: u16,
    /// Header flags.
    pub flags: u16,
    /// Questions, in wire order.
    pub questions: Vec<DnsQuestion>,
    /// Answer records, in wire order.
    pub answers: Vec<DnsRecord>,
}

impl DnsMessage {
    /// Creates a query with recursion desired.
    pub fn query(id: u16, name: impl AsRef<str>) -> Result<Self, DnsError> {
        Ok(DnsMessage {
            id,
            flags: FLAG_RD,
            questions: vec![DnsQuestion::a(name)?],
            answers: Vec::new(),
        })
    }

    /// Creates an authoritative positive response echoing `question`.
    pub fn response(id: u16, question: &DnsQuestion, answers: Vec<DnsRecord>) -> Self {
        DnsMessage {
            id,
            flags: FLAG_QR | FLAG_AA | FLAG_RD,
            questions: vec![question.clone()],
            answers,
        }
    }

    /// Creates an authoritative NXDOMAIN response echoing `question`.
    pub fn nxdomain(id: u16, question: &DnsQuestion) -> Self {
        DnsMessage {
            id,
            flags: FLAG_QR | FLAG_AA | FLAG_RD | RCODE_NXDOMAIN,
            questions: vec![question.clone()],
            answers: Vec::new(),
        }
    }

    /// True for responses (QR set).
    pub fn is_response(&self) -> bool {
        self.flags & FLAG_QR != 0
    }

    /// Response code (low four flag bits).
    pub fn rcode(&self) -> u16 {
        self.flags & RCODE_MASK
    }

    /// True for an NXDOMAIN response.
    pub fn is_nxdomain(&self) -> bool {
        self.is_response() && self.rcode() == RCODE_NXDOMAIN
    }

    /// `A` record addresses, in answer order.
    pub fn addresses(&self) -> Vec<Ipv4Addr> {
        self.answers.iter().filter_map(DnsRecord::a_ip).collect()
    }

    /// Encodes the message without name compression.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        for question in &self.questions {
            encode_name(&question.name, &mut out);
            out.extend_from_slice(&question.qtype.to_be_bytes());
            out.extend_from_slice(&question.qclass.to_be_bytes());
        }
        for record in &self.answers {
            encode_name(&record.name, &mut out);
            out.extend_from_slice(&record.rtype.to_be_bytes());
            out.extend_from_slice(&record.class.to_be_bytes());
            out.extend_from_slice(&record.ttl.to_be_bytes());
            out.extend_from_slice(&(record.rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&record.rdata);
        }
        out
    }

    /// Decodes a message. Trailing bytes after the parsed sections are
    /// tolerated (some transports pad UDP payloads).
    pub fn decode(bytes: &[u8]) -> Result<Self, DnsError> {
        if bytes.len() < 12 {
            return Err(DnsError::Truncated);
        }
        let u16_at = |offset: usize| -> Result<u16, DnsError> {
            Ok(u16::from_be_bytes(
                bytes
                    .get(offset..offset + 2)
                    .ok_or(DnsError::Truncated)?
                    .try_into()
                    .map_err(|_| DnsError::Truncated)?,
            ))
        };
        let id = u16_at(0)?;
        let flags = u16_at(2)?;
        let qdcount = u16_at(4)?;
        let ancount = u16_at(6)?;
        let nscount = u16_at(8)?;
        let arcount = u16_at(10)?;
        if qdcount as usize > bytes.len() || ancount as usize > bytes.len() {
            return Err(DnsError::BadCount);
        }

        let mut offset = 12usize;
        let mut questions = Vec::with_capacity(qdcount as usize);
        for _ in 0..qdcount {
            let (name, consumed) = decode_name(bytes, offset)?;
            offset += consumed;
            let qtype = u16_at(offset)?;
            let qclass = u16_at(offset + 2)?;
            offset += 4;
            questions.push(DnsQuestion::new(name, qtype, qclass));
        }

        fn read_records(
            bytes: &[u8],
            offset: &mut usize,
            count: u16,
            keep: bool,
        ) -> Result<Vec<DnsRecord>, DnsError> {
            let mut records = Vec::with_capacity(if keep { count as usize } else { 0 });
            for _ in 0..count {
                let (name, consumed) = decode_name(bytes, *offset)?;
                *offset += consumed;
                let header = bytes
                    .get(*offset..*offset + 10)
                    .ok_or(DnsError::Truncated)?;
                let rtype = u16::from_be_bytes([header[0], header[1]]);
                let class = u16::from_be_bytes([header[2], header[3]]);
                let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
                let rdlength = u16::from_be_bytes([header[8], header[9]]) as usize;
                *offset += 10;
                let rdata = bytes
                    .get(*offset..*offset + rdlength)
                    .ok_or(DnsError::Truncated)?
                    .to_vec();
                *offset += rdlength;
                if keep {
                    records.push(DnsRecord::new(name, rtype, class, ttl, rdata));
                }
            }
            Ok(records)
        }

        let answers = read_records(bytes, &mut offset, ancount, true)?;
        let _authority = read_records(bytes, &mut offset, nscount, false)?;
        let _additional = read_records(bytes, &mut offset, arcount, false)?;

        Ok(DnsMessage {
            id,
            flags,
            questions,
            answers,
        })
    }
}

fn encode_name(name: &DnsName, out: &mut Vec<u8>) {
    if name.as_str() == "." {
        out.push(0);
        return;
    }
    for label in name.as_str().split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn decode_name(bytes: &[u8], offset: usize) -> Result<(DnsName, usize), DnsError> {
    let start = offset;
    let mut cursor = offset;
    let mut consumed = 0usize;
    let mut labels: Vec<String> = Vec::new();
    let mut hops = 0usize;

    loop {
        let len = *bytes.get(cursor).ok_or(DnsError::Truncated)? as usize;
        if len & 0xC0 == 0xC0 {
            let low = *bytes.get(cursor + 1).ok_or(DnsError::Truncated)? as usize;
            let pointer = ((len & 0x3F) << 8) | low;
            if pointer >= bytes.len() {
                return Err(DnsError::CompressionLoop);
            }
            if consumed == 0 {
                consumed = cursor + 2 - start;
            }
            cursor = pointer;
            hops += 1;
            if hops > MAX_HOPS {
                return Err(DnsError::CompressionLoop);
            }
            continue;
        }
        if len == 0 {
            if consumed == 0 {
                consumed = cursor + 1 - start;
            }
            break;
        }
        if len > 63 {
            return Err(DnsError::BadName);
        }
        let label_bytes = bytes
            .get(cursor + 1..cursor + 1 + len)
            .ok_or(DnsError::Truncated)?;
        let label = std::str::from_utf8(label_bytes).map_err(|_| DnsError::BadName)?;
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DnsError::BadName);
        }
        labels.push(label.to_ascii_lowercase());
        cursor += 1 + len;
    }

    let canonical = labels.join(".");
    if canonical.len() > 253 {
        return Err(DnsError::BadName);
    }
    let name = if canonical.is_empty() {
        DnsName::root()
    } else {
        DnsName(canonical)
    };
    Ok((name, consumed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, last)
    }

    #[test]
    fn query_round_trips() {
        let msg = DnsMessage::query(0x1234, "PC0.Example.COM").expect("query");
        let bytes = msg.encode();
        let decoded = DnsMessage::decode(&bytes).expect("decode");
        assert_eq!(decoded.id, 0x1234);
        assert_eq!(decoded.flags, FLAG_RD);
        assert_eq!(decoded.questions.len(), 1);
        assert_eq!(decoded.questions[0].name.as_str(), "pc0.example.com");
        assert!(decoded.questions[0].is_a());
        assert!(decoded.answers.is_empty());
        assert!(!decoded.is_response());
    }

    #[test]
    fn response_with_two_a_records_round_trips() {
        let question = DnsQuestion::a("www.example").expect("question");
        let answers = vec![
            DnsRecord::a("www.example", ip(10), 60).expect("record"),
            DnsRecord::a("www.example", ip(11), 60).expect("record"),
        ];
        let msg = DnsMessage::response(7, &question, answers);
        let decoded = DnsMessage::decode(&msg.encode()).expect("decode");
        assert!(decoded.is_response());
        assert_eq!(decoded.rcode(), 0);
        assert_eq!(decoded.addresses(), vec![ip(10), ip(11)]);
    }

    #[test]
    fn compression_pointer_in_answer_is_resolved() {
        // Header: 1 question, 1 answer. Question name at offset 12 is
        // "www" + 0. Answer name is a pointer to offset 12, followed by a
        // minimal A record.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&9u16.to_be_bytes());
        bytes.extend_from_slice(&(FLAG_QR | FLAG_AA | FLAG_RD).to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&0u16.to_be_bytes());
        bytes.extend_from_slice(&[3, b'w', b'w', b'w', 0]);
        bytes.extend_from_slice(&TYPE_A.to_be_bytes());
        bytes.extend_from_slice(&CLASS_IN.to_be_bytes());
        bytes.extend_from_slice(&[0xC0, 0x0C]);
        bytes.extend_from_slice(&TYPE_A.to_be_bytes());
        bytes.extend_from_slice(&CLASS_IN.to_be_bytes());
        bytes.extend_from_slice(&30u32.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&ip(5).octets());

        let decoded = DnsMessage::decode(&bytes).expect("decode");
        assert_eq!(decoded.questions[0].name.as_str(), "www");
        assert_eq!(decoded.answers[0].name.as_str(), "www");
        assert_eq!(decoded.addresses(), vec![ip(5)]);
    }

    #[test]
    fn nxdomain_is_recognized() {
        let question = DnsQuestion::a("missing.local").expect("question");
        let msg = DnsMessage::nxdomain(3, &question);
        let decoded = DnsMessage::decode(&msg.encode()).expect("decode");
        assert!(decoded.is_nxdomain());
        assert!(decoded.addresses().is_empty());
    }

    #[test]
    fn invalid_names_are_rejected() {
        assert!(DnsName::parse("").is_ok()); // root
        assert!(matches!(DnsName::parse("a..b"), Err(DnsError::BadName)));
        assert!(matches!(DnsName::parse(".a"), Err(DnsError::BadName)));
        let long = "a".repeat(64);
        assert!(matches!(DnsName::parse(long), Err(DnsError::BadName)));
        assert!(matches!(DnsName::parse("bad name"), Err(DnsError::BadName)));
    }

    #[test]
    fn malformed_messages_are_rejected() {
        assert!(matches!(DnsMessage::decode(&[0; 8]), Err(DnsError::Truncated)));
        let mut bytes = DnsMessage::query(1, "a").expect("query").encode();
        bytes.truncate(bytes.len() - 1);
        assert!(matches!(DnsMessage::decode(&bytes), Err(DnsError::Truncated)));
        // Compression pointer loop.
        let mut looped = DnsMessage::query(1, "a").expect("query").encode();
        looped[12] = 0xC0;
        looped[13] = 0x0C;
        assert!(matches!(
            DnsMessage::decode(&looped),
            Err(DnsError::CompressionLoop) | Err(DnsError::BadName) | Err(DnsError::Truncated)
        ));
    }

    #[test]
    fn opaque_records_survive_round_trip() {
        let question = DnsQuestion::a("x").expect("question");
        let record = DnsRecord::new(
            DnsName::parse("x").expect("name"),
            28, // AAAA
            CLASS_IN,
            120,
            vec![0x20, 1, 0, 2],
        );
        let msg = DnsMessage::response(1, &question, vec![record]);
        let decoded = DnsMessage::decode(&msg.encode()).expect("decode");
        assert_eq!(decoded.answers[0].rtype, 28);
        assert_eq!(decoded.answers[0].rdata, vec![0x20, 1, 0, 2]);
        assert!(decoded.addresses().is_empty());
    }
}
