//! Ethernet II frames, including 802.1Q VLAN tags.

use crate::mac::MacAddr;
use crate::{PacketError, PacketResult};
use std::fmt;

/// Ethernet minimum frame size excluding FCS (we do not model FCS).
pub const MIN_FRAME_NO_FCS: usize = 60;
/// Classic Ethernet MTU (IP payload limit).
pub const DEFAULT_MTU: usize = 1500;

/// EtherType values used by the simulator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtherType {
    /// Internet Protocol version 4.
    Ipv4,
    /// Address Resolution Protocol.
    Arp,
    /// Internet Protocol version 6.
    Ipv6,
    /// VLAN-tagged frame (802.1Q); inner EtherType follows the tag.
    Vlan,
    /// Any other EtherType.
    Other(u16),
}

impl EtherType {
    /// The 16-bit wire value.
    pub const fn to_u16(self) -> u16 {
        match self {
            EtherType::Ipv4 => 0x0800,
            EtherType::Arp => 0x0806,
            EtherType::Ipv6 => 0x86DD,
            EtherType::Vlan => 0x8100,
            EtherType::Other(v) => v,
        }
    }

    /// Interprets a 16-bit wire value.
    pub const fn from_u16(v: u16) -> Self {
        match v {
            0x0800 => EtherType::Ipv4,
            0x0806 => EtherType::Arp,
            0x86DD => EtherType::Ipv6,
            0x8100 => EtherType::Vlan,
            other => EtherType::Other(other),
        }
    }
}

impl fmt::Display for EtherType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EtherType::Ipv4 => write!(f, "IPv4"),
            EtherType::Arp => write!(f, "ARP"),
            EtherType::Ipv6 => write!(f, "IPv6"),
            EtherType::Vlan => write!(f, "VLAN"),
            EtherType::Other(v) => write!(f, "0x{v:04x}"),
        }
    }
}

/// One 802.1Q tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VlanTag {
    /// VLAN identifier, 1–4094 (0 means priority tag, 4095 reserved).
    pub vlan_id: u16,
    /// 802.1p priority, 0–7.
    pub priority: u8,
    /// DEI bit.
    pub drop_eligible: bool,
}

impl VlanTag {
    /// A tag with default priority, no DEI.
    pub const fn new(vlan_id: u16) -> Self {
        VlanTag {
            vlan_id,
            priority: 0,
            drop_eligible: false,
        }
    }

    fn from_tci(tci: u16) -> Self {
        VlanTag {
            vlan_id: tci & 0x0FFF,
            priority: (tci >> 13) as u8,
            drop_eligible: (tci & 0x1000) != 0,
        }
    }

    fn to_tci(self) -> u16 {
        ((self.priority as u16) << 13)
            | (u16::from(self.drop_eligible) << 12)
            | (self.vlan_id & 0x0FFF)
    }
}

/// An Ethernet II frame. The payload excludes VLAN tags; when tags are
/// present the wire order is `dst, src, tags..., ethertype, payload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Destination MAC.
    pub dst: MacAddr,
    /// Source MAC.
    pub src: MacAddr,
    /// 802.1Q tags, outermost first. Typically zero or one.
    pub vlans: Vec<VlanTag>,
    /// The (innermost) EtherType.
    pub ethertype: EtherType,
    /// Payload bytes following the EtherType field.
    pub payload: Vec<u8>,
}

impl Frame {
    /// Builds an untagged frame.
    pub fn new(dst: MacAddr, src: MacAddr, ethertype: EtherType, payload: Vec<u8>) -> Self {
        Frame {
            dst,
            src,
            vlans: Vec::new(),
            ethertype,
            payload,
        }
    }

    /// The VLAN used for forwarding decisions: the outermost tag id, or
    /// `None` for untagged traffic (interpreted per-port).
    pub fn outer_vlan(&self) -> Option<u16> {
        self.vlans.first().map(|t| t.vlan_id)
    }

    /// Total on-wire size including headers and VLAN tags, without FCS.
    pub fn wire_len(&self) -> usize {
        14 + 4 * self.vlans.len() + self.payload.len()
    }

    /// Encodes the frame to wire format. The payload is zero-padded to the
    /// 60-byte minimum (64-byte frame with FCS), matching real NICs.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.wire_len().max(MIN_FRAME_NO_FCS));
        buf.extend_from_slice(&self.dst.0);
        buf.extend_from_slice(&self.src.0);
        for (i, tag) in self.vlans.iter().enumerate() {
            let tpid = if i == 0 && self.vlans.len() > 1 {
                0x88a8u16
            } else {
                0x8100
            };
            buf.extend_from_slice(&tpid.to_be_bytes());
            buf.extend_from_slice(&tag.to_tci().to_be_bytes());
        }
        buf.extend_from_slice(&self.ethertype.to_u16().to_be_bytes());
        buf.extend_from_slice(&self.payload);
        while buf.len() < MIN_FRAME_NO_FCS {
            buf.push(0);
        }
        buf
    }

    /// Decodes a frame from wire bytes. FCS, if present, must already be
    /// stripped; trailing padding is kept in the payload and is expected to
    /// be stripped by the L3 layer using the IP total-length field.
    pub fn decode(data: &[u8]) -> PacketResult<Self> {
        if data.len() < 14 {
            return Err(PacketError::Truncated {
                offset: data.len(),
                context: "ethernet header",
            });
        }
        let dst = MacAddr([data[0], data[1], data[2], data[3], data[4], data[5]]);
        let src = MacAddr([data[6], data[7], data[8], data[9], data[10], data[11]]);
        let mut pos = 12;
        let mut vlans = Vec::new();
        let mut ethertype = EtherType::from_u16(u16::from_be_bytes([data[pos], data[pos + 1]]));
        while matches!(ethertype, EtherType::Vlan | EtherType::Other(0x88a8)) {
            if data.len() < pos + 6 {
                return Err(PacketError::Truncated {
                    offset: pos,
                    context: "802.1Q tag",
                });
            }
            vlans.push(VlanTag::from_tci(u16::from_be_bytes([
                data[pos + 2],
                data[pos + 3],
            ])));
            pos += 4;
            ethertype = EtherType::from_u16(u16::from_be_bytes([data[pos], data[pos + 1]]));
        }
        let payload = data[pos + 2..].to_vec();
        Ok(Frame {
            dst,
            src,
            vlans,
            ethertype,
            payload,
        })
    }

    /// Human-readable summary for event logs.
    pub fn summary(&self) -> String {
        if self.dst.is_multicast()
            && let Some(records) = crate::membership::records(self)
        {
            return format!(
                "{} Report {} records, first group {}",
                if self.ethertype == EtherType::Ipv4 {
                    "IGMPv3"
                } else {
                    "MLDv2"
                },
                records.len(),
                records[0].group
            );
        }
        if self.dst.is_multicast()
            && !self.dst.is_broadcast()
            && let Some((event, group)) = crate::membership::message(self)
        {
            return format!(
                "{} {event:?} group {group}",
                if group.is_ipv4() { "IGMP" } else { "MLD" }
            );
        }
        if let Some(p) = crate::discovery::Protocol::classify(self)
            && let Some(a) = crate::discovery::Advertisement::parse(self)
        {
            return format!("{} {} port {} TTL {}s", p.name(), a.system, a.port, a.ttl);
        }
        if let Some(message) = crate::vlan::Message::parse(self) {
            return message.summary();
        }
        if self.vlans.len() == 2 {
            return format!(
                "QinQ S-VLAN {} C-VLAN {} {} → {}",
                self.vlans[0].vlan_id, self.vlans[1].vlan_id, self.src, self.dst
            );
        }
        if self.ethertype == EtherType::Ipv6
            && let Ok(ip) = crate::ipv6::Packet::decode(&self.payload)
        {
            return ip.summary();
        }
        let b = &self.payload;
        if let Some(a) = crate::pagp::Advertisement::decode(self) {
            return format!(
                "PAgP {} group {} port {} partner {} consistent {}",
                if a.desirable { "desirable" } else { "auto" },
                a.local.group,
                a.local.port,
                a.partner.device,
                a.consistent
            );
        }
        if self.dst.0 == [1, 128, 194, 0, 0, 2]
            && self.ethertype == EtherType::Other(0x8809)
            && b.len() == 110
            && b.starts_with(&[1, 1, 1, 20])
        {
            return format!(
                "LACP actor key {} port {} state {:02x}",
                u16::from_be_bytes([b[12], b[13]]),
                u16::from_be_bytes([b[16], b[17]]),
                b[18]
            );
        }
        if self.dst.0 == [1, 0, 12, 204, 204, 205]
            && matches!(b.len(), 50 | 51)
            && b.starts_with(&[170, 170, 3, 0, 0, 12, 1, 11])
        {
            let v = u16::from_be_bytes([b[b.len() - 2], b[b.len() - 1]]);
            return format!(
                "STP BPDU VLAN {v} version {} root {:016x} flags {:02x}",
                b[10],
                u64::from_be_bytes(b[13..21].try_into().unwrap()),
                b[12]
            );
        }
        if self.dst.0 == [1, 128, 194, 0, 0, 0]
            && b.len() >= 105
            && b.starts_with(&[66, 66, 3, 0, 0, 3, 2])
        {
            return format!(
                "STP MSTP BPDU root {:016x} revision {} digest {:032x} hops {} instances {}",
                u64::from_be_bytes(b[8..16].try_into().unwrap()),
                u16::from_be_bytes([b[74], b[75]]),
                u128::from_be_bytes(b[76..92].try_into().unwrap()),
                b[104],
                (b.len() - 105) / 16
            );
        }
        if self.dst.0 == [1, 128, 194, 0, 0, 0]
            && b.len() >= 39
            && b.starts_with(&[66, 66, 3, 0, 0, 2, 2])
        {
            return format!(
                "RSTP BPDU root {:016x} proposal {} agreement {}",
                u64::from_be_bytes(b[8..16].try_into().unwrap()),
                b[7] & 2 != 0,
                b[7] & 64 != 0
            );
        }
        if self.dst.0 == [1, 128, 194, 0, 0, 0]
            && self.payload.starts_with(&[66, 66, 3, 0, 0, 0, 128])
        {
            return "STP topology change notification".into();
        }
        if self.dst.0 == [1, 128, 194, 0, 0, 0]
            && self.ethertype == EtherType::Other(38)
            && self.payload.len() >= 38
            && self.payload[..7] == [66, 66, 3, 0, 0, 0, 0]
        {
            let b = &self.payload;
            return format!(
                "STP BPDU root {:016x} cost {} bridge {:016x} port {:04x} age {}s TC {} TCA {}",
                u64::from_be_bytes(b[8..16].try_into().unwrap()),
                u32::from_be_bytes(b[16..20].try_into().unwrap()),
                u64::from_be_bytes(b[20..28].try_into().unwrap()),
                u16::from_be_bytes([b[28], b[29]]),
                b[30],
                b[7] & 1,
                (b[7] >> 7) & 1
            );
        }
        let vlan = self
            .outer_vlan()
            .map(|v| format!(", vlan {v}"))
            .unwrap_or_default();
        format!(
            "{} -> {} [{}{}, {} B]",
            self.src,
            self.dst,
            self.ethertype,
            vlan,
            self.payload.len()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::BROADCAST;

    fn sample() -> Frame {
        Frame::new(
            BROADCAST,
            MacAddr([0x00, 0x01, 0x02, 0x03, 0x04, 0x05]),
            EtherType::Arp,
            vec![1, 2, 3, 4],
        )
    }

    #[test]
    fn encode_decode_roundtrip() {
        let f = sample();
        let bytes = f.encode();
        assert_eq!(bytes.len(), 60, "padded to minimum frame size");
        // Decoding keeps Ethernet padding (real NICs deliver it), so the
        // invariant is: decode(encode(f)) re-encodes to the same bytes.
        let d = Frame::decode(&bytes).unwrap();
        assert_eq!(d.encode(), bytes);
        assert_eq!(&d.payload[..4], &[1, 2, 3, 4]);
    }

    #[test]
    fn vlan_tag_roundtrip() {
        let mut f = sample();
        f.vlans.push(VlanTag {
            vlan_id: 100,
            priority: 5,
            drop_eligible: true,
        });
        let bytes = f.encode();
        // 14 header + 4 tag + 4 payload = 22, padded to the 60-byte minimum.
        assert_eq!(bytes.len(), 60);
        // TPID at offset 12
        assert_eq!(&bytes[12..14], &0x8100u16.to_be_bytes());
        let d = Frame::decode(&bytes).unwrap();
        assert_eq!(d.encode(), bytes);
        assert_eq!(d.outer_vlan(), Some(100));
        assert_eq!(d.vlans[0].priority, 5);
        assert!(d.vlans[0].drop_eligible);
    }

    #[test]
    fn truncated_header_is_an_error() {
        let e = Frame::decode(&[0u8; 13]).unwrap_err();
        assert!(matches!(e, PacketError::Truncated { .. }));
    }

    #[test]
    fn summary_is_readable() {
        let s = sample().summary();
        assert!(s.contains("ARP") && s.contains("4 B"), "{s}");
    }
}
