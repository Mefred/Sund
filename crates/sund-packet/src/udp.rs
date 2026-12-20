//! User Datagram Protocol (RFC 768).

use crate::checksum::pseudo_header_checksum;
use crate::{PacketError, PacketResult};
use std::net::IpAddr;

/// A UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    /// Source port.
    pub src_port: u16,
    /// Destination port.
    pub dst_port: u16,
    /// Checksum as transmitted. Decoders accept a zero (unset) checksum.
    pub checksum: u16,
    /// Application payload.
    pub payload: Vec<u8>,
}

impl UdpDatagram {
    /// Builds a datagram with a zero checksum.
    pub fn new(src_port: u16, dst_port: u16, payload: Vec<u8>) -> Self {
        UdpDatagram {
            src_port,
            dst_port,
            checksum: 0,
            payload,
        }
    }

    /// Computes and stores the checksum for delivery over `src`/`dst`.
    pub fn with_checksum(mut self, src: IpAddr, dst: IpAddr) -> Self {
        self.checksum = self.compute_checksum(src, dst);
        self
    }

    /// Computes the checksum including the pseudo-header.
    pub fn compute_checksum(&self, src: IpAddr, dst: IpAddr) -> u16 {
        let mut buf = Vec::with_capacity(8 + self.payload.len());
        buf.extend_from_slice(&self.encode_header());
        buf.extend_from_slice(&self.payload);
        let sum = match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                pseudo_header_checksum(&s.octets(), &d.octets(), 17, &buf)
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                pseudo_header_checksum(&s.octets(), &d.octets(), 17, &buf)
            }
            _ => return 0,
        };
        // RFC 768 reserves the all-zero wire field for an omitted checksum.
        if sum == 0 { u16::MAX } else { sum }
    }

    fn encode_header(&self) -> [u8; 8] {
        let len = u16::try_from(self.wire_len()).unwrap_or(0);
        let mut h = [0u8; 8];
        h[0..2].copy_from_slice(&self.src_port.to_be_bytes());
        h[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
        h[4..6].copy_from_slice(&len.to_be_bytes());
        h[6..8].copy_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        h
    }

    /// Total datagram length in bytes.
    pub fn wire_len(&self) -> usize {
        8 + self.payload.len()
    }

    /// Encodes header + payload (checksum field as stored).
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.wire_len());
        buf.extend_from_slice(&self.encode_header());
        buf[6..8].copy_from_slice(&self.checksum.to_be_bytes());
        buf.extend_from_slice(&self.payload);
        buf
    }

    /// Decodes a datagram. The checksum is *not* verified here; callers
    /// verify with [`UdpDatagram::verify_checksum`] when they know the
    /// addresses (the wire form alone does not carry them).
    pub fn decode(data: &[u8]) -> PacketResult<Self> {
        if data.len() < 8 {
            return Err(PacketError::Truncated {
                offset: data.len(),
                context: "udp header",
            });
        }
        let len = u16::from_be_bytes([data[4], data[5]]) as usize;
        let len = if data.len() > 65535 && len == 0 {
            data.len()
        } else {
            len
        };
        if len < 8 || len > data.len() || (data.len() > 65535 && len != data.len()) {
            return Err(PacketError::Unsupported {
                context: "udp length",
                value: len as u64,
            });
        }
        Ok(UdpDatagram {
            src_port: u16::from_be_bytes([data[0], data[1]]),
            dst_port: u16::from_be_bytes([data[2], data[3]]),
            checksum: u16::from_be_bytes([data[6], data[7]]),
            payload: data[8..len].to_vec(),
        })
    }

    /// Verifies the stored checksum against the given addresses. A stored
    /// checksum of zero means "not set" (allowed by RFC 768 for IPv4).
    pub fn verify_checksum(&self, src: IpAddr, dst: IpAddr) -> bool {
        if self.checksum == 0 {
            return src.is_ipv4() && dst.is_ipv4();
        }
        self.compute_checksum(src, dst) == self.checksum
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn roundtrip() {
        let d = UdpDatagram::new(53, 5000, vec![1, 2, 3, 4, 5]);
        let bytes = d.encode();
        assert_eq!(bytes.len(), 13);
        let dec = UdpDatagram::decode(&bytes).unwrap();
        assert_eq!(dec, d);
        assert_eq!(dec.wire_len(), 13);
    }

    #[test]
    fn length_shorter_than_buffer_is_honored() {
        let mut bytes = UdpDatagram::new(1, 2, vec![0u8; 10]).encode();
        bytes.extend_from_slice(&[0xFF; 6]); // trailing garbage
        let d = UdpDatagram::decode(&bytes).unwrap();
        assert_eq!(d.payload.len(), 10);
    }

    #[test]
    fn checksum_verify() {
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let d = UdpDatagram::new(68, 67, vec![9; 12]).with_checksum(src, dst);
        assert_ne!(d.checksum, 0);
        assert!(d.verify_checksum(src, dst));
        // Note: the pseudo-header sum is commutative in the addresses, so
        // swapping endpoints cannot corrupt-detect; that matches real IP.
        assert!(d.verify_checksum(dst, src));
        // A changed payload fails verification.
        let mut bad = d.clone();
        bad.payload.push(1);
        assert!(!bad.verify_checksum(src, dst));
        // Zero checksum counts as unset.
        assert!(UdpDatagram::new(1, 2, vec![]).verify_checksum(src, dst));
    }

    #[test]
    fn ipv6_requires_checksum_and_maps_computed_zero_to_all_ones() {
        let src = "fe80::1".parse().unwrap();
        let dst = "ff02::1:2".parse().unwrap();
        let mut d = UdpDatagram::new(546, 547, vec![0, 0]);
        assert!(!d.verify_checksum(src, dst));
        // Complete the ones-complement sum to 0xffff.
        d.payload = d.compute_checksum(src, dst).to_be_bytes().to_vec();
        let d = d.with_checksum(src, dst);
        assert_eq!(d.checksum, u16::MAX);
        assert!(d.verify_checksum(src, dst));
    }
    #[test]
    fn truncated_header_rejected() {
        assert!(UdpDatagram::decode(&[0u8; 7]).is_err());
    }
}
