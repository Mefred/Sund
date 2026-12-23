//! IGMPv1/v2 and MLDv1 membership control on an Ethernet segment.
use crate::{EtherType, Frame, checksum::checksum_ok, ipv4::Ipv4Packet, ipv6::Packet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Query,
    Report,
    Leave,
}
pub fn message(f: &Frame) -> Option<(Event, IpAddr)> {
    let (event, addr) = match f.ethertype {
        EtherType::Ipv4 if f.payload.get(9) == Some(&2) => {
            let ip = Ipv4Packet::decode(&f.payload).ok()?;
            if ip.ttl != 1
                || ip.fragment_offset != 0
                || ip.more_fragments
                || ip.payload.len() != 8
                || !ip.dst.is_multicast()
                || !checksum_ok(&ip.payload)
            {
                return None;
            }
            let group = Ipv4Addr::from(<[u8; 4]>::try_from(&ip.payload[4..]).ok()?);
            let event = match ip.payload[0] {
                0x11 => Event::Query,
                0x12 | 0x16 if ip.dst == group => Event::Report,
                0x17 if ip.dst == Ipv4Addr::new(224, 0, 0, 2) => Event::Leave,
                _ => return None,
            };
            (event, IpAddr::V4(group))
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
            if ip.data.len() != 24 || !ip.valid_icmp() || ip.data[1] != 0 {
                return None;
            }
            let group = Ipv6Addr::from(<[u8; 16]>::try_from(&ip.data[8..]).ok()?);
            let event = match ip.data[0] {
                130 => Event::Query,
                131 if ip.dst == group => Event::Report,
                132 if ip.dst == Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2) => Event::Leave,
                _ => return None,
            };
            (event, IpAddr::V6(group))
        }
        _ => return None,
    };
    (addr.is_multicast() || event == Event::Query && addr.is_unspecified()).then_some((event, addr))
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
