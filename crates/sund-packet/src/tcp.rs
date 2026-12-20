//! Transmission Control Protocol header (RFC 9293).
//!
//! Connection state lives in the device stack.

use crate::checksum::pseudo_header_checksum;
use crate::{PacketError, PacketResult};
use bitflags_lite::TcpFlags;
use std::net::IpAddr;

/// Maximum segment size option kind.
pub const OPT_KIND_MSS: u8 = 2;

/// A TCP segment (header + payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegment {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgement number (valid when [`TcpFlags::ACK`] is set).
    pub ack: u32,
    /// Flag bits.
    pub flags: u8,
    /// Receive window.
    pub window: u16,
    /// Checksum as transmitted.
    pub checksum: u16,
    /// Urgent pointer (valid when [`TcpFlags::URG`] is set).
    pub urgent: u16,
    /// Raw options (e.g. MSS), padded to 4-byte multiples on encode.
    pub options: Vec<u8>,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl TcpSegment {
    /// Builds a segment with no options and zero checksum.
    pub fn new(src_port: u16, dst_port: u16, flags: u8, seq: u32, ack: u32) -> Self {
        TcpSegment {
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            window: 8192,
            checksum: 0,
            urgent: 0,
            options: Vec::new(),
            payload: Vec::new(),
        }
    }

    /// `true` when the SYN flag is set.
    pub const fn is_syn(&self) -> bool {
        self.flags & TcpFlags::SYN != 0
    }

    /// `true` when the ACK flag is set.
    pub const fn is_ack(&self) -> bool {
        self.flags & TcpFlags::ACK != 0
    }

    /// `true` when the FIN flag is set.
    pub const fn is_fin(&self) -> bool {
        self.flags & TcpFlags::FIN != 0
    }

    /// `true` when the RST flag is set.
    pub const fn is_rst(&self) -> bool {
        self.flags & TcpFlags::RST != 0
    }

    /// Header length in bytes including options.
    pub fn header_len(&self) -> usize {
        20 + self.options.len().div_ceil(4) * 4
    }

    /// Computes the checksum over the pseudo-header and segment.
    pub fn compute_checksum(&self, src: IpAddr, dst: IpAddr) -> u16 {
        let mut buf = Vec::with_capacity(self.header_len() + self.payload.len());
        buf.extend_from_slice(&self.encode_header(0));
        buf.extend_from_slice(&self.payload);
        match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                pseudo_header_checksum(&s.octets(), &d.octets(), 6, &buf)
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                pseudo_header_checksum(&s.octets(), &d.octets(), 6, &buf)
            }
            _ => 0,
        }
    }

    fn encode_header(&self, checksum: u16) -> Vec<u8> {
        let data_offset = (self.header_len() / 4) as u8;
        let mut buf = Vec::with_capacity(self.header_len());
        buf.extend_from_slice(&self.src_port.to_be_bytes());
        buf.extend_from_slice(&self.dst_port.to_be_bytes());
        buf.extend_from_slice(&self.seq.to_be_bytes());
        buf.extend_from_slice(&self.ack.to_be_bytes());
        buf.push(data_offset << 4);
        buf.push(self.flags & 0x3F);
        buf.extend_from_slice(&self.window.to_be_bytes());
        buf.extend_from_slice(&checksum.to_be_bytes());
        buf.extend_from_slice(&self.urgent.to_be_bytes());
        buf.extend_from_slice(&self.options);
        while (buf.len() - 20) % 4 != 0 {
            buf.push(0);
        }
        buf
    }

    /// Encodes header + payload with the checksum field as stored.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = self.encode_header(self.checksum);
        buf.extend_from_slice(&self.payload);
        buf
    }

    /// Decodes a segment. Checksums are verified by the caller, which must
    /// supply the IP addresses via [`TcpSegment::verify_checksum`].
    pub fn decode(data: &[u8]) -> PacketResult<Self> {
        if data.len() < 20 {
            return Err(PacketError::Truncated {
                offset: data.len(),
                context: "tcp header",
            });
        }
        let data_offset = (data[12] >> 4) as usize;
        if data_offset < 5 {
            return Err(PacketError::Unsupported {
                context: "tcp data offset",
                value: data_offset as u64,
            });
        }
        let header_len = data_offset * 4;
        if data.len() < header_len {
            return Err(PacketError::Truncated {
                offset: data.len(),
                context: "tcp header with options",
            });
        }
        // A zero is EOL only at an option boundary. MSS 1024 ends in 0x00.
        let wire = &data[20..header_len];
        let mut end = 0;
        while end < wire.len() {
            match wire[end] {
                0 => break,
                1 => end += 1,
                _ => {
                    let len = wire.get(end + 1).copied().unwrap_or(0) as usize;
                    if len < 2 || end + len > wire.len() {
                        // Preserve malformed option data for packet inspection.
                        end = wire.len();
                        break;
                    }
                    end += len;
                }
            }
        }
        let options = wire[..end].to_vec();
        Ok(TcpSegment {
            src_port: u16::from_be_bytes([data[0], data[1]]),
            dst_port: u16::from_be_bytes([data[2], data[3]]),
            seq: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
            ack: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
            flags: data[13] & 0x3F,
            window: u16::from_be_bytes([data[14], data[15]]),
            checksum: u16::from_be_bytes([data[16], data[17]]),
            urgent: u16::from_be_bytes([data[18], data[19]]),
            options,
            payload: data[header_len..].to_vec(),
        })
    }

    /// Verifies the stored checksum against the given addresses.
    pub fn verify_checksum(&self, src: IpAddr, dst: IpAddr) -> bool {
        src.is_ipv4() == dst.is_ipv4() && self.compute_checksum(src, dst) == self.checksum
    }
}

/// Minimal flag constants shared by the (future) TCP stack and tests.
#[allow(non_snake_case)]
pub mod bitflags_lite {
    /// TCP header flag bits.
    pub mod TcpFlags {
        /// Finite.
        pub const FIN: u8 = 0x01;
        /// Synchronize.
        pub const SYN: u8 = 0x02;
        /// Reset.
        pub const RST: u8 = 0x04;
        /// Push.
        pub const PSH: u8 = 0x08;
        /// Acknowledge.
        pub const ACK: u8 = 0x10;
        /// Urgent.
        pub const URG: u8 = 0x20;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitflags_lite::TcpFlags;
    use std::net::Ipv4Addr;

    #[test]
    fn syn_roundtrip() {
        let mut seg = TcpSegment::new(12345, 80, TcpFlags::SYN, 1000, 0);
        seg.options = vec![OPT_KIND_MSS, 4, 0x05, 0xB4]; // MSS 1460
        let bytes = seg.encode();
        assert_eq!(bytes.len(), 24);
        let d = TcpSegment::decode(&bytes).unwrap();
        assert_eq!(d, seg);
        assert!(d.is_syn() && !d.is_ack());
        assert_eq!(d.header_len(), 24);
    }

    #[test]
    fn mss_with_zero_low_byte_is_not_padding() {
        let mut seg = TcpSegment::new(1, 2, TcpFlags::SYN, 5, 0);
        seg.options = vec![1, OPT_KIND_MSS, 4, 4, 0];
        assert_eq!(
            TcpSegment::decode(&seg.encode()).unwrap().options,
            seg.options
        );
    }

    #[test]
    fn options_are_padded_to_word_boundary() {
        let mut seg = TcpSegment::new(1, 2, TcpFlags::ACK, 5, 6);
        seg.options = vec![1, 1, 1]; // 3 bytes -> padded to 4
        assert_eq!(seg.header_len(), 24);
        let d = TcpSegment::decode(&seg.encode()).unwrap();
        assert_eq!(d.options, seg.options);
        assert_eq!(d.payload.len(), 0);
    }

    #[test]
    fn payload_roundtrip() {
        let mut seg = TcpSegment::new(1, 2, TcpFlags::ACK | TcpFlags::PSH, 1, 1);
        seg.payload = b"hello".to_vec();
        let d = TcpSegment::decode(&seg.encode()).unwrap();
        assert_eq!(d.payload, b"hello");
        assert!(d.is_ack() && !d.is_syn());
    }

    #[test]
    fn checksum_verify() {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut seg = TcpSegment::new(80, 44444, TcpFlags::SYN | TcpFlags::ACK, 7, 8);
        seg.checksum = seg.compute_checksum(src, dst);
        assert!(seg.verify_checksum(src, dst));
        seg.payload.push(1);
        assert!(!seg.verify_checksum(src, dst));
        seg.payload.clear();
        // Corrupting flags invalidates the checksum.
        seg.flags |= TcpFlags::FIN;
        assert!(!seg.verify_checksum(src, dst));
        // Zero checksum is invalid for TCP.
        seg.checksum = 0;
        assert!(!seg.verify_checksum(src, dst));
    }
}
