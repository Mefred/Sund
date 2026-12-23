//! Validated IGMP and MLD control messages shared by inspection and switching.
use crate::{
    EtherType, Frame, MacAddr,
    checksum::{checksum_ok, internet_checksum},
    ipv4::{Ipv4Packet, Ipv4Protocol},
    ipv6::Packet,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Query,
    Report,
    Leave,
}

fn address(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
        16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
        _ => None,
    }
}
pub fn source(f: &Frame) -> Option<IpAddr> {
    address(match f.ethertype {
        EtherType::Ipv4 => f.payload.get(12..16)?,
        EtherType::Ipv6 => f.payload.get(8..24)?,
        _ => return None,
    })
}
fn control(f: &Frame) -> Option<(IpAddr, Vec<u8>)> {
    match f.ethertype {
        EtherType::Ipv4 if f.payload.get(9) == Some(&2) => {
            let ip = Ipv4Packet::decode(&f.payload).ok()?;
            (ip.ttl == 1
                && ip.fragment_offset == 0
                && !ip.more_fragments
                && ip.dst.is_multicast()
                && ip.payload.len() >= 8
                && checksum_ok(&ip.payload))
            .then_some((ip.dst.into(), ip.payload))
        }
        EtherType::Ipv6 if matches!(f.payload.get(6), Some(0 | 58)) => {
            let mut ip = Packet::decode(&f.payload).ok()?;
            if ip.hops != 1 || !ip.dst.is_multicast() {
                return None;
            }
            if ip.next == 0 {
                let len = (*ip.data.get(1)? as usize + 1) * 8;
                ip.next = ip.data[0];
                ip.data = ip.data.get(len..)?.to_vec();
            }
            (ip.valid_icmp() && ip.data[1] == 0).then_some((ip.dst.into(), ip.data))
        }
        _ => None,
    }
}
pub fn message(f: &Frame) -> Option<(Event, IpAddr)> {
    let (dst, b) = control(f)?;
    let (size, n, leave) = if dst.is_ipv6() {
        (
            24,
            16,
            IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2)),
        )
    } else {
        (8, 4, IpAddr::V4(Ipv4Addr::new(224, 0, 0, 2)))
    };
    let group = address(b.get(size - n..size)?)?;
    let event = match (dst.is_ipv6(), b[0]) {
        (false, 0x11) | (true, 130) => {
            if b.len() != size {
                let count =
                    u16::from_be_bytes(b.get(size + 2..size + 4)?.try_into().ok()?) as usize;
                if b.len() != size + 4 + count * n || group.is_unspecified() && count != 0 {
                    return None;
                }
            }
            Event::Query
        }
        _ if b.len() != size => return None,
        (false, 0x12 | 0x16) | (true, 131) if group == dst => Event::Report,
        (false, 0x17) | (true, 132) if dst == leave => Event::Leave,
        _ => return None,
    };
    (group.is_multicast() || event == Event::Query && group.is_unspecified())
        .then_some((event, group))
}
pub struct Record {
    pub kind: u8,
    pub group: IpAddr,
    pub sources: Vec<IpAddr>,
}
/// Validate the entire report before allowing any forwarding state changes.
pub fn records(f: &Frame) -> Option<Vec<Record>> {
    let n = match destination_bytes(f)? {
        IpAddr::V4(a) if a == Ipv4Addr::new(224, 0, 0, 22) => 4,
        IpAddr::V6(a) if a == Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 22) => 16,
        _ => return None,
    };
    let (_, b) = control(f)?;
    if b[0] != if n == 4 { 0x22 } else { 143 } {
        return None;
    }
    let count = u16::from_be_bytes([b[6], b[7]]) as usize;
    if count == 0 || count > (b.len() - 8) / (4 + n) {
        return None;
    }
    let mut out = Vec::with_capacity(count);
    let mut tail = &b[8..];
    for _ in 0..count {
        let head = tail.get(..4 + n)?;
        let group = address(&head[4..])?;
        let kind = head[0];
        if !(1..=6).contains(&kind) || !group.is_multicast() {
            return None;
        }
        let bytes = n * u16::from_be_bytes([head[2], head[3]]) as usize;
        let mut sources = Vec::new();
        for src in tail.get(4 + n..4 + n + bytes)?.chunks_exact(n) {
            let addr = address(src)?;
            if addr.is_unspecified() || addr.is_multicast() {
                return None;
            }
            sources.push(addr);
        }
        tail = tail.get(4 + n + bytes + 4 * head[1] as usize..)?;
        out.push(Record {
            kind,
            group,
            sources,
        });
    }
    tail.is_empty().then_some(out)
}
fn destination_bytes(f: &Frame) -> Option<IpAddr> {
    address(match f.ethertype {
        EtherType::Ipv4 => f.payload.get(16..20)?,
        EtherType::Ipv6 => f.payload.get(24..40)?,
        _ => return None,
    })
}
pub fn query(mac: MacAddr, src: IpAddr) -> Frame {
    build_query(mac, src, None)
}
pub fn group_query(mac: MacAddr, src: IpAddr, group: IpAddr) -> Option<Frame> {
    (group.is_multicast() && src.is_ipv6() == group.is_ipv6())
        .then(|| build_query(mac, src, Some(group)))
}
fn build_query(mac: MacAddr, src: IpAddr, group: Option<IpAddr>) -> Frame {
    match src {
        IpAddr::V4(a) => {
            let mut b = vec![0x11, 100, 0, 0, 0, 0, 0, 0, 2, 125, 0, 0];
            let dst = if let Some(IpAddr::V4(g)) = group {
                b[1] = 10;
                b[4..8].copy_from_slice(&g.octets());
                g
            } else {
                Ipv4Addr::new(224, 0, 0, 1)
            };
            let sum = internet_checksum(&b);
            b[2..4].copy_from_slice(&sum.to_be_bytes());
            let mut ip = Ipv4Packet::new(a, dst, Ipv4Protocol::Other(2), b);
            ip.ttl = 1;
            ip.options = vec![148, 4, 0, 0];
            Frame::new(
                MacAddr([
                    1,
                    0,
                    94,
                    dst.octets()[1] & 127,
                    dst.octets()[2],
                    dst.octets()[3],
                ]),
                mac,
                EtherType::Ipv4,
                ip.encode(),
            )
        }
        IpAddr::V6(a) => {
            let mut body = vec![0; 20];
            let dst = if let Some(IpAddr::V6(g)) = group {
                body[4..20].copy_from_slice(&g.octets());
                body[..2].copy_from_slice(&1000u16.to_be_bytes());
                g
            } else {
                body[..2].copy_from_slice(&10000u16.to_be_bytes());
                Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)
            };
            let bytes = dst.octets();
            body.extend([2, 125, 0, 0]);
            let mut ip = Packet::icmp(a, dst, 1, 130, &body);
            ip.next = 0;
            ip.data.splice(..0, [58, 0, 5, 2, 0, 0, 1, 0]);
            Frame::new(
                MacAddr([51, 51, bytes[12], bytes[13], bytes[14], bytes[15]]),
                mac,
                EtherType::Ipv6,
                ip.encode().expect("fixed size MLD query"),
            )
        }
    }
}
pub fn destination(f: &Frame) -> Option<IpAddr> {
    match f.ethertype {
        EtherType::Ipv4 => {
            let addr = Ipv4Addr::from(<[u8; 4]>::try_from(f.payload.get(16..20)?).ok()?);
            (addr.is_multicast() && addr.octets()[..3] != [224, 0, 0]).then_some(addr.into())
        }
        EtherType::Ipv6 => {
            let addr = Ipv6Addr::from(<[u8; 16]>::try_from(f.payload.get(24..40)?).ok()?);
            (addr.is_multicast() && addr.octets()[1] & 15 > 2).then_some(addr.into())
        }
        _ => None,
    }
}
