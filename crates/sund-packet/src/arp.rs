//! Address Resolution Protocol (RFC 826).

use crate::mac::MacAddr;
use crate::{PacketError, PacketResult};
use std::net::Ipv4Addr;

/// Hardware type: Ethernet (1).
pub const HTYPE_ETHERNET: u16 = 1;
/// Protocol type: IPv4 (0x0800).
pub const PTYPE_IPV4: u16 = 0x0800;
/// Operation: request.
pub const OP_REQUEST: u16 = 1;
/// Operation: reply.
pub const OP_REPLY: u16 = 2;

/// An Ethernet/IPv4 ARP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    /// 1 = request, 2 = reply.
    pub operation: u16,
    /// Sender hardware (MAC) address.
    pub sender_mac: MacAddr,
    /// Sender protocol (IPv4) address.
    pub sender_ip: Ipv4Addr,
    /// Target hardware address; zeroed in requests.
    pub target_mac: MacAddr,
    /// Target protocol address.
    pub target_ip: Ipv4Addr,
}

impl ArpPacket {
    /// Builds an ARP request (`target_mac` is zeroed).
    pub fn request(sender_mac: MacAddr, sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Self {
        ArpPacket {
            operation: OP_REQUEST,
            sender_mac,
            sender_ip,
            target_mac: MacAddr::default(),
            target_ip,
        }
    }

    /// Builds an ARP reply.
    pub fn reply(
        sender_mac: MacAddr,
        sender_ip: Ipv4Addr,
        target_mac: MacAddr,
        target_ip: Ipv4Addr,
    ) -> Self {
        ArpPacket {
            operation: OP_REPLY,
            sender_mac,
            sender_ip,
            target_mac,
            target_ip,
        }
    }

    /// `true` for operation 2.
    pub const fn is_reply(self) -> bool {
        self.operation == OP_REPLY
    }

    /// `true` for operation 1.
    pub const fn is_request(self) -> bool {
        self.operation == OP_REQUEST
    }

    /// Encodes the 28-byte Ethernet/IPv4 ARP payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(28);
        buf.extend_from_slice(&HTYPE_ETHERNET.to_be_bytes());
        buf.extend_from_slice(&PTYPE_IPV4.to_be_bytes());
        buf.push(6); // hlen
        buf.push(4); // plen
        buf.extend_from_slice(&self.operation.to_be_bytes());
        buf.extend_from_slice(&self.sender_mac.0);
        buf.extend_from_slice(&self.sender_ip.octets());
        buf.extend_from_slice(&self.target_mac.0);
        buf.extend_from_slice(&self.target_ip.octets());
        buf
    }

    /// Decodes an Ethernet/IPv4 ARP payload.
    pub fn decode(data: &[u8]) -> PacketResult<Self> {
        if data.len() < 28 {
            return Err(PacketError::Truncated {
                offset: data.len(),
                context: "arp packet",
            });
        }
        let htype = u16::from_be_bytes([data[0], data[1]]);
        let ptype = u16::from_be_bytes([data[2], data[3]]);
        if htype != HTYPE_ETHERNET || ptype != 0x0800 {
            return Err(PacketError::Unsupported {
                context: "arp htype/ptype",
                value: ((htype as u64) << 16) | ptype as u64,
            });
        }
        Ok(ArpPacket {
            operation: u16::from_be_bytes([data[6], data[7]]),
            sender_mac: MacAddr([data[8], data[9], data[10], data[11], data[12], data[13]]),
            sender_ip: Ipv4Addr::new(data[14], data[15], data[16], data[17]),
            target_mac: MacAddr([data[18], data[19], data[20], data[21], data[22], data[23]]),
            target_ip: Ipv4Addr::new(data[24], data[25], data[26], data[27]),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::BROADCAST;

    #[test]
    fn request_roundtrip() {
        let req = ArpPacket::request(
            MacAddr([1, 2, 3, 4, 5, 6]),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        );
        let bytes = req.encode();
        assert_eq!(bytes.len(), 28);
        assert_eq!(ArpPacket::decode(&bytes).unwrap(), req);
    }

    #[test]
    fn reply_fields_roundtrip() {
        let rep = ArpPacket::reply(
            MacAddr([6, 5, 4, 3, 2, 1]),
            Ipv4Addr::new(10, 0, 0, 2),
            MacAddr([1, 2, 3, 4, 5, 6]),
            Ipv4Addr::new(10, 0, 0, 1),
        );
        let d = ArpPacket::decode(&rep.encode()).unwrap();
        assert!(d.is_reply());
        assert_eq!(d.sender_mac, MacAddr([6, 5, 4, 3, 2, 1]));
        assert_eq!(d.target_ip, Ipv4Addr::new(10, 0, 0, 1));
    }

    #[test]
    fn broadcast_request_helper_targets_zero_mac() {
        let req = ArpPacket::request(BROADCAST, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST);
        assert!(req.is_request());
        assert_eq!(req.target_mac, MacAddr::default());
    }
}
