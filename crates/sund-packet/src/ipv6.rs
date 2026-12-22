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
/// Maximum simulated IPv6 packet size including all headers.
// The Jumbo Payload field excludes the fixed header. A contiguous
// allocation on a 32-bit host must also fit in isize.
pub const MAX_MTU: usize = if usize::BITS > 32 {
    (u32::MAX as usize).saturating_add(40)
} else {
    isize::MAX as usize
};
fn invalid_jumbo() -> PacketError {
    PacketError::Unsupported {
        context: "IPv6 Jumbo Payload option",
        value: 194,
    }
}
// Keep the canonical Jumbo-only Hop-by-Hop header out of the transport view.
// Never normalize away other options or accept a Fragment header in a jumbo.
fn jumbo_chain(mut next: u8, mut data: &[u8]) -> PacketResult<()> {
    for _ in 0..16 {
        let len = match next {
            0 | 44 => return Err(invalid_jumbo()),
            43 | 60 if data.len() >= 2 => (data[1] as usize + 1) * 8,
            51 if data.len() >= 2 => (data[1] as usize + 2) * 4,
            43 | 60 | 51 => return Err(invalid_jumbo()),
            _ => return Ok(()),
        };
        next = data[0];
        data = data.get(len..).ok_or_else(invalid_jumbo)?;
    }
    Err(invalid_jumbo())
}
// Return the advertised IPv6 payload size and the first header width.
fn jumbo_header(data: &[u8]) -> PacketResult<(usize, usize)> {
    let width = (*data.get(1).ok_or_else(invalid_jumbo)? as usize + 1) * 8;
    let h = data.get(..width).ok_or_else(invalid_jumbo)?;
    let mut size = None;
    let mut pos = 2;
    while pos < width {
        if h[pos] == 0 {
            pos += 1;
            continue;
        }
        let len = *h.get(pos + 1).ok_or_else(invalid_jumbo)? as usize + 2;
        if pos + len > width {
            return Err(invalid_jumbo());
        }
        if h[pos] == 194 {
            if pos % 4 != 2 || len != 6 || size.is_some() {
                return Err(invalid_jumbo());
            }
            size = Some(u32::from_be_bytes(h[pos + 2..pos + 6].try_into().unwrap()) as usize);
        }
        pos += len;
    }
    let size = size.ok_or_else(invalid_jumbo)?;
    if !(65536..=MAX_MTU - 40).contains(&size) || data.len() < size {
        return Err(invalid_jumbo());
    }
    jumbo_chain(h[0], &data[width..size])?;
    Ok((size, width))
}
impl Packet {
    pub fn wire_len(&self) -> usize {
        self.data.len()
            + if self.data.len() > 65535 && self.next != 0 {
                48
            } else {
                40
            }
    }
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
        let (offset, n, next) = if n == 0 && b[6] == 0 {
            let (len, width) = jumbo_header(&b[40..])?;
            // Preserve additional options and jumbo lengths where removing the
            // extension would change the representation when forwarding.
            if width == 8 && len > 65543 {
                (48, len - 8, b[40])
            } else {
                (40, len, 0)
            }
        } else {
            (40, n, b[6])
        };
        let data = b.get(offset..offset + n).ok_or(PacketError::Truncated {
            offset: b.len(),
            context: "IPv6 payload",
        })?;
        if next == 0 && (2..=65535).contains(&data.len()) {
            let end = ((data[1] as usize + 1) * 8).min(data.len());
            let mut i = 2;
            while i < end {
                if data[i] == 194 {
                    return Err(invalid_jumbo());
                }
                i += if data[i] == 0 {
                    1
                } else {
                    2 + data.get(i + 1).copied().unwrap_or_default() as usize
                };
            }
        }
        Ok(Self {
            class_flow: u32::from_be_bytes(head[..4].try_into().unwrap()) & 0x0fffffff,
            src: Ipv6Addr::from(<[u8; 16]>::try_from(&head[8..24]).unwrap()),
            dst: Ipv6Addr::from(<[u8; 16]>::try_from(&head[24..40]).unwrap()),
            hops: b[7],
            next,
            data: data.to_vec(),
        })
    }
    pub fn encode(&self) -> PacketResult<Vec<u8>> {
        let len = u16::try_from(self.data.len()).unwrap_or_default();
        let jumbo = self.data.len() > 65535;
        if jumbo {
            if self.wire_len() > MAX_MTU {
                return Err(invalid_jumbo());
            }
            if self.next == 0 {
                if jumbo_header(&self.data)?.0 != self.data.len() {
                    return Err(invalid_jumbo());
                }
            } else {
                jumbo_chain(self.next, &self.data)?;
            }
        }
        let mut b = Vec::with_capacity(self.wire_len());
        b.extend((0x60000000 | (self.class_flow & 0x0fffffff)).to_be_bytes());
        b.extend(len.to_be_bytes());
        b.extend([if jumbo { 0 } else { self.next }, self.hops]);
        b.extend(self.src.octets());
        b.extend(self.dst.octets());
        if jumbo && self.next != 0 {
            b.extend([self.next, 0, 194, 4]);
            b.extend(((self.data.len() + 8) as u32).to_be_bytes());
        }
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

#[test]
fn jumbo_lengths_and_checksum() {
    use crate::udp::UdpDatagram;
    let src = Ipv6Addr::LOCALHOST;
    let dst = Ipv6Addr::UNSPECIFIED;
    let udp = UdpDatagram::new(1, 7, vec![255; 150001]).with_checksum(src.into(), dst.into());
    let p = Packet {
        src,
        dst,
        hops: 64,
        next: 17,
        class_flow: 0,
        data: udp.encode(),
    };
    let raw = p.encode().unwrap();
    assert_eq!(raw[4..7], [0, 0, 0]);
    assert_eq!(raw[40..44], [17, 0, 194, 4]);
    assert_eq!(raw[44..48], 150017u32.to_be_bytes());
    assert_eq!(raw[52..54], [0, 0]);
    let mut pseudo = src.octets().to_vec();
    pseudo.extend(dst.octets());
    pseudo.extend(150009u32.to_be_bytes());
    pseudo.extend(17u32.to_be_bytes());
    pseudo.extend(&raw[48..]);
    assert!(crate::checksum::checksum_ok(&pseudo));
    assert_eq!(Packet::decode(&raw).unwrap(), p);
    assert_eq!(UdpDatagram::decode(&raw[48..]).unwrap(), udp);
    for (index, value) in [
        (5, 8),
        (40, 44),
        (41, 1),
        (42, 0),
        (43, 3),
        (44, 255),
        (45, 0),
    ] {
        let mut bad = raw.clone();
        bad[index] = value;
        assert!(Packet::decode(&bad).is_err());
    }
    assert!(Packet::decode(&raw[..raw.len() - 1]).is_err());
    assert!(Packet { next: 44, ..p }.encode().is_err());
}

#[test]
fn jumbo_hop_options_preserve_padding_and_check_alignment() {
    let mut data = vec![17, 1, 1, 2, 0, 0, 194, 4, 0, 1, 0, 0, 1, 2, 0, 0];
    data.resize(65536, 0);
    let p = Packet {
        src: Ipv6Addr::LOCALHOST,
        dst: Ipv6Addr::UNSPECIFIED,
        hops: 64,
        next: 0,
        class_flow: 0,
        data,
    };
    let raw = p.encode().unwrap();
    assert_eq!(raw.len(), 65576);
    assert_eq!(Packet::decode(&raw).unwrap(), p);
    let mut bad = raw.clone();
    bad[42..48].copy_from_slice(&[194, 4, 0, 1, 0, 0]);
    bad[48..56].fill(0);
    bad[50..56].copy_from_slice(&[194, 4, 0, 1, 0, 0]);
    assert!(Packet::decode(&bad).is_err());
    let mut misaligned = raw.clone();
    misaligned[42..56].fill(0);
    misaligned[43..49].copy_from_slice(&[194, 4, 0, 1, 0, 0]);
    assert!(Packet::decode(&misaligned).is_err());
    let mut fragmented = raw;
    fragmented[40] = 60;
    fragmented[56] = 44;
    assert!(Packet::decode(&fragmented).is_err());
}

#[test]
fn jumbo_length_boundaries_do_not_allocate_from_advertised_size() {
    let mut packet = Packet {
        src: Ipv6Addr::LOCALHOST,
        dst: Ipv6Addr::UNSPECIFIED,
        hops: 1,
        next: 17,
        class_flow: 0,
        data: vec![],
    };
    for len in [65535, 65536, 262143, 262144, 262145, 1048577] {
        packet.data.resize(len, 42);
        let raw = packet.encode().unwrap();
        assert_eq!(raw.len(), len + if len > 65535 { 48 } else { 40 });
        assert_eq!(Packet::decode(&raw).unwrap(), packet);
    }
    let mut header = packet.encode().unwrap();
    header.truncate(48);
    for size in [0u32, 65535, 65536, u32::MAX - 39, u32::MAX] {
        header[44..48].copy_from_slice(&size.to_be_bytes());
        assert!(Packet::decode(&header).is_err());
    }
}
