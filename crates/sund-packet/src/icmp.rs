//! ICMPv4 (RFC 792), the subset simulated by Sund.
//!
//! Supported message types:
//! * Echo Request / Echo Reply (ping)
//! * Destination Unreachable (host, port, network)
//! * Time Exceeded (TTL expired in transit)

use crate::{PacketError, PacketResult};

/// Echo request.
pub const TYPE_ECHO_REQUEST: u8 = 8;
/// Echo reply.
pub const TYPE_ECHO_REPLY: u8 = 0;
/// Destination unreachable.
pub const TYPE_DEST_UNREACHABLE: u8 = 3;
/// Source quench (legacy; decoded only).
pub const TYPE_SOURCE_QUENCH: u8 = 4;
/// Time exceeded.
pub const TYPE_TIME_EXCEEDED: u8 = 11;

/// Destination unreachable: network unreachable.
pub const CODE_NET_UNREACHABLE: u8 = 0;
/// Destination unreachable: host unreachable.
pub const CODE_HOST_UNREACHABLE: u8 = 1;
/// Destination unreachable: port unreachable.
pub const CODE_PORT_UNREACHABLE: u8 = 3;
/// Time exceeded: TTL expired in transit.
pub const CODE_TTL_EXPIRED: u8 = 0;

/// An ICMPv4 message. `rest` is the 4-byte "rest of header" field; for
/// echo messages it is the identifier and sequence number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icmpv4 {
    /// Message type (see the constants above).
    pub msg_type: u8,
    /// Message code.
    pub code: u8,
    /// Rest of header (echo: `(id, seq)` packed big-endian).
    pub rest: [u8; 4],
    /// Message payload. For errors, this is the original IP header plus
    /// the first 8 bytes of the original datagram (RFC 792).
    pub payload: Vec<u8>,
}

impl Icmpv4 {
    /// Builds an echo request with the given identifier and sequence.
    pub fn echo_request(id: u16, seq: u16, payload: Vec<u8>) -> Self {
        let mut rest = [0u8; 4];
        rest[0..2].copy_from_slice(&id.to_be_bytes());
        rest[2..4].copy_from_slice(&seq.to_be_bytes());
        Icmpv4 {
            msg_type: TYPE_ECHO_REQUEST,
            code: 0,
            rest,
            payload,
        }
    }

    /// Builds the echo reply for a request (same id/seq, same payload).
    pub fn echo_reply_for(&self) -> Option<Self> {
        if self.msg_type != TYPE_ECHO_REQUEST {
            return None;
        }
        Some(Icmpv4 {
            msg_type: TYPE_ECHO_REPLY,
            code: 0,
            rest: self.rest,
            payload: self.payload.clone(),
        })
    }

    /// Echo identifier (big-endian in `rest`).
    pub fn echo_id(&self) -> u16 {
        u16::from_be_bytes([self.rest[0], self.rest[1]])
    }

    /// Echo sequence number (big-endian in `rest`).
    pub fn echo_seq(&self) -> u16 {
        u16::from_be_bytes([self.rest[2], self.rest[3]])
    }

    /// Builds a destination-unreachable error quoting the original packet.
    pub fn dest_unreachable(code: u8, original: &[u8]) -> Self {
        let mut quoted = original.to_vec();
        quoted.truncate(28.min(original.len())); // IP header + 8 bytes
        Icmpv4 {
            msg_type: TYPE_DEST_UNREACHABLE,
            code,
            rest: [0; 4],
            payload: quoted,
        }
    }

    /// Builds a time-exceeded error quoting the original packet.
    pub fn time_exceeded(code: u8, original: &[u8]) -> Self {
        let mut quoted = original.to_vec();
        quoted.truncate(28.min(original.len()));
        Icmpv4 {
            msg_type: TYPE_TIME_EXCEEDED,
            code,
            rest: [0; 4],
            payload: quoted,
        }
    }

    /// `true` for echo request.
    pub const fn is_echo_request(&self) -> bool {
        self.msg_type == TYPE_ECHO_REQUEST
    }

    /// `true` for echo reply.
    pub const fn is_echo_reply(&self) -> bool {
        self.msg_type == TYPE_ECHO_REPLY
    }

    /// `true` for any error message that quotes the original datagram.
    pub const fn is_error(&self) -> bool {
        matches!(self.msg_type, TYPE_DEST_UNREACHABLE | TYPE_TIME_EXCEEDED | TYPE_SOURCE_QUENCH)
    }

    /// Encodes the message with the ICMP checksum computed.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4 + self.payload.len());
        buf.push(self.msg_type);
        buf.push(self.code);
        buf.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        buf.extend_from_slice(&self.rest);
        buf.extend_from_slice(&self.payload);
        let cks = crate::checksum::internet_checksum(&buf);
        buf[2..4].copy_from_slice(&cks.to_be_bytes());
        buf
    }

    /// Decodes a message, verifying the checksum.
    pub fn decode(data: &[u8]) -> PacketResult<Self> {
        if data.len() < 4 {
            return Err(PacketError::Truncated {
                offset: data.len(),
                context: "icmp header",
            });
        }
        if !crate::checksum::checksum_ok(data) {
            return Err(PacketError::BadChecksum { context: "icmp" });
        }
        Ok(Icmpv4 {
            msg_type: data[0],
            code: data[1],
            rest: [data[4], data[5], data[6], data[7]],
            payload: data[8..].to_vec(),
        })
    }

    /// Short description for logs, e.g. `Echo (ping) request seq=1`.
    pub fn summary(&self) -> String {
        match self.msg_type {
            TYPE_ECHO_REQUEST => format!("Echo (ping) request seq={}", self.echo_seq()),
            TYPE_ECHO_REPLY => format!("Echo (ping) reply seq={}", self.echo_seq()),
            TYPE_DEST_UNREACHABLE => format!(
                "Destination unreachable ({})",
                match self.code {
                    CODE_NET_UNREACHABLE => "network unreachable",
                    CODE_HOST_UNREACHABLE => "host unreachable",
                    CODE_PORT_UNREACHABLE => "port unreachable",
                    _ => "code",
                }
            ),
            TYPE_TIME_EXCEEDED => format!(
                "Time exceeded ({})",
                match self.code {
                    CODE_TTL_EXPIRED => "TTL expired in transit",
                    _ => "code",
                }
            ),
            other => format!("ICMP type={other} code={}", self.code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo(id: u16, seq: u16, payload: Vec<u8>) -> Icmpv4 {
        let mut icmp = Icmpv4 {
            msg_type: TYPE_ECHO_REQUEST,
            code: 0,
            rest: [0; 4],
            payload,
        };
        icmp.rest[0..2].copy_from_slice(&id.to_be_bytes());
        icmp.rest[2..4].copy_from_slice(&seq.to_be_bytes());
        icmp
    }

    #[test]
    fn echo_roundtrip_with_checksum() {
        let e = echo(0x1234, 5, vec![b'a'; 32]);
        let bytes = e.encode();
        assert_eq!(bytes.len(), 40); // 8-byte header + 32-byte payload
        let d = Icmpv4::decode(&bytes).unwrap();
        assert_eq!(d, e);
        assert_eq!(d.echo_id(), 0x1234);
        assert_eq!(d.echo_seq(), 5);
    }

    #[test]
    fn corrupted_icmp_rejected() {
        let mut bytes = echo(1, 1, vec![0; 8]).encode();
        bytes[8] ^= 0xFF;
        assert!(matches!(
            Icmpv4::decode(&bytes),
            Err(PacketError::BadChecksum { .. })
        ));
    }

    #[test]
    fn reply_preserves_id_seq_and_payload() {
        let e = echo(2, 9, vec![1, 2, 3]);
        let r = e.echo_reply_for().unwrap();
        assert!(r.is_echo_reply());
        assert_eq!(r.echo_id(), 2);
        assert_eq!(r.echo_seq(), 9);
        assert_eq!(r.payload, vec![1, 2, 3]);
    }

    #[test]
    fn error_messages_quote_original() {
        let original = [0u8; 40];
        let u = Icmpv4::dest_unreachable(CODE_HOST_UNREACHABLE, &original);
        assert_eq!(u.payload.len(), 28);
        assert!(u.is_error());
        assert!(u.summary().contains("host unreachable"));
    }
}
