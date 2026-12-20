//! IPv6 fixed header and checksum-protected ICMPv6 messages.
use crate::{MacAddr, PacketError, PacketResult, checksum::pseudo_header_checksum};
use std::net::Ipv6Addr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub hops: u8,
    pub next: u8,
    pub class_flow: u32,
    pub data: Vec<u8>,
}
impl Packet {
    pub fn decode(b: &[u8]) -> PacketResult<Self> {
        let head = b.get(..40).ok_or(PacketError::Truncated {
            offset: b.len(),
            context: "IPv6 header",
        })?;
        if head[0] >> 4 != 6 {
            return Err(PacketError::Unsupported {
                context: "IPv6 version",
                value: (head[0] >> 4).into(),
            });
        }
        let n = u16::from_be_bytes([b[4], b[5]]) as usize;
        let data = b.get(40..40 + n).ok_or(PacketError::Truncated {
            offset: b.len(),
            context: "IPv6 payload",
        })?;
        Ok(Self {
            class_flow: u32::from_be_bytes(head[..4].try_into().unwrap()) & 0x0fffffff,
            src: Ipv6Addr::from(<[u8; 16]>::try_from(&head[8..24]).unwrap()),
            dst: Ipv6Addr::from(<[u8; 16]>::try_from(&head[24..40]).unwrap()),
            hops: b[7],
            next: b[6],
            data: data.to_vec(),
        })
    }
    pub fn encode(&self) -> PacketResult<Vec<u8>> {
        let len = u16::try_from(self.data.len()).map_err(|_| PacketError::Unsupported {
            context: "IPv6 jumbo payload",
            value: self.data.len() as u64,
        })?;
        let mut b = Vec::with_capacity(40 + self.data.len());
        b.extend((0x60000000 | (self.class_flow & 0x0fffffff)).to_be_bytes());
        b.extend(len.to_be_bytes());
        b.extend([self.next, self.hops]);
        b.extend(self.src.octets());
        b.extend(self.dst.octets());
        b.extend(&self.data);
        Ok(b)
    }
    pub fn icmp(src: Ipv6Addr, dst: Ipv6Addr, hops: u8, kind: u8, body: &[u8]) -> Self {
        Self::icmp_code(src, dst, hops, kind, 0, body)
    }
    pub fn icmp_code(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        hops: u8,
        kind: u8,
        code: u8,
        body: &[u8],
    ) -> Self {
        let mut data = vec![kind, code, 0, 0];
        data.extend(body);
        let sum = pseudo_header_checksum(&src.octets(), &dst.octets(), 58, &data);
        data[2..4].copy_from_slice(&sum.to_be_bytes());
        Self {
            src,
            dst,
            hops,
            next: 58,
            class_flow: 0,
            data,
        }
    }
    pub fn valid_icmp(&self) -> bool {
        self.next == 58
            && self.data.len() >= 8
            && pseudo_header_checksum(&self.src.octets(), &self.dst.octets(), 58, &self.data) == 0
    }
    pub fn summary(&self) -> String {
        if let Some(m) = crate::dhcp6::Message::decode(self) {
            return format!(
                "DHCPv6 {:?} xid {:06x} IAID {} {} -> {} address {}",
                m.kind,
                m.xid,
                m.iaid,
                self.src,
                self.dst,
                m.address.map_or_else(|| "none".into(), |a| a.to_string())
            );
        }
        if self.next == 44 && self.data.len() >= 8 {
            let field = u16::from_be_bytes([self.data[2], self.data[3]]);
            let id = u32::from_be_bytes(self.data[4..8].try_into().unwrap());
            return format!(
                "IPv6 fragment {id} offset {} more {} {} -> {}",
                field & !7,
                field & 1,
                self.src,
                self.dst
            );
        }
        if self.next == 6
            && let Ok(seg) = crate::tcp::TcpSegment::decode(&self.data)
        {
            return format!(
                "TCP [{}]:{} -> [{}]:{} flags {:#x} seq {} ack {} window {} len {}",
                self.src,
                seg.src_port,
                self.dst,
                seg.dst_port,
                seg.flags,
                seg.seq,
                seg.ack,
                seg.window,
                seg.payload.len()
            );
        }
        let name = match (self.next, self.data.first()) {
            (58, Some(133)) => "NDP router solicitation",
            (58, Some(134)) => "NDP router advertisement",
            (58, Some(135)) => "NDP solicitation",
            (58, Some(136)) => "NDP advertisement",
            (58, Some(128)) => "ICMPv6 echo request",
            (58, Some(129)) => "ICMPv6 echo reply",
            (58, Some(137)) => "NDP redirect",
            (58, Some(1)) => "ICMPv6 destination unreachable",
            (58, Some(2)) => "ICMPv6 packet too big",
            (58, Some(4)) => "ICMPv6 parameter problem",
            (58, Some(3)) => "ICMPv6 time exceeded",
            _ => "IPv6",
        };
        format!(
            "{name} {} -> {} hop limit {}",
            self.src, self.dst, self.hops
        )
    }
}
pub fn solicited(ip: Ipv6Addr) -> (Ipv6Addr, MacAddr) {
    let b = ip.octets();
    (
        Ipv6Addr::from(0xff0200000000000000000001ff000000u128 | (u128::from(ip) & 0xffffff)),
        MacAddr([51, 51, 255, b[13], b[14], b[15]]),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_validation() {
        let src = "2001:db8::1".parse().unwrap();
        let dst = "2001:db8::2".parse().unwrap();
        let p = Packet::icmp(src, dst, 64, 128, &[0, 1, 0, 2, 3]);
        let mut bytes = p.encode().unwrap();
        for i in 0..bytes.len() {
            assert!(Packet::decode(&bytes[..i]).is_err());
        }
        assert_eq!(Packet::decode(&bytes).unwrap(), p);
        assert!(p.valid_icmp());
        bytes[48] ^= 1;
        assert!(!Packet::decode(&bytes).unwrap().valid_icmp());
        assert_eq!(solicited(dst).0.to_string(), "ff02::1:ff00:2");
    }
}
