//! Translation of unfragmented IPv4 transport endpoints. Validate the
//! original checksum before rewriting so translation never repairs corruption.
use crate::{
    checksum::{internet_checksum, pseudo_header_checksum},
    ipv4::{Ipv4Packet, Ipv4Protocol},
};
use Ipv4Protocol::{Icmp, Tcp, Udp};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Source,
    Destination,
}

fn word(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}
/// Return (local port or echo identifier, remote port).
pub fn endpoints(p: &Ipv4Packet, side: Side) -> Result<(u16, u16), &'static str> {
    if p.fragment_offset != 0 || p.more_fragments {
        return Err("fragment translation unsupported");
    }
    let b = &p.payload;
    if b.len() < 8 {
        return Err("short transport header");
    }
    match p.protocol {
        Icmp => {
            if !matches!(b[0], 0 | 8) || b[1] != 0 {
                return Err("expected ICMP echo");
            }
            if internet_checksum(b) != 0 {
                return Err("bad ICMP checksum");
            }
            return Ok((word(b, 4), 0));
        }
        Udp if usize::from(word(b, 4)) != b.len() => return Err("bad UDP length"),
        Tcp if b.len() < 20 || b[12] >> 4 < 5 || usize::from(b[12] >> 4) * 4 > b.len() => {
            return Err("bad TCP data offset");
        }
        Udp | Tcp => {
            if !(p.protocol == Udp && word(b, 6) == 0)
                && pseudo_header_checksum(&p.src.octets(), &p.dst.octets(), p.protocol.to_u8(), b)
                    != 0
            {
                return Err("bad transport checksum");
            }
        }
        _ => return Err("unsupported PAT protocol"),
    }
    Ok(if side == Side::Source {
        (word(b, 0), word(b, 2))
    } else {
        (word(b, 2), word(b, 0))
    })
}

pub fn rewrite(
    p: &mut Ipv4Packet,
    side: Side,
    addr: Ipv4Addr,
    port: Option<u16>,
) -> Result<(), &'static str> {
    if p.fragment_offset != 0 || p.more_fragments {
        return Err("fragment translation unsupported");
    }
    if matches!(p.protocol, Icmp | Udp | Tcp) || port.is_some() {
        endpoints(p, side)?;
    }
    match side {
        Side::Source => p.src = addr,
        Side::Destination => p.dst = addr,
    }
    let b = &mut p.payload;
    if let Some(v) = port {
        let i = if p.protocol == Icmp {
            4
        } else if side == Side::Source {
            0
        } else {
            2
        };
        b[i..i + 2].copy_from_slice(&v.to_be_bytes());
    }
    let offset = match p.protocol {
        Icmp => 2,
        Udp if word(b, 6) != 0 => 6,
        Tcp => 16,
        _ => return Ok(()),
    };
    b[offset..offset + 2].fill(0);
    let mut sum = if p.protocol == Icmp {
        internet_checksum(b)
    } else {
        pseudo_header_checksum(&p.src.octets(), &p.dst.octets(), p.protocol.to_u8(), b)
    };
    if p.protocol == Udp && sum == 0 {
        sum = u16::MAX;
    }
    b[offset..offset + 2].copy_from_slice(&sum.to_be_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{icmp::Icmpv4, tcp::TcpSegment, udp::UdpDatagram};
    #[test]
    fn translates_and_restores_wire_checksums() {
        let inside = Ipv4Addr::new(10, 1, 0, 2);
        let outside = Ipv4Addr::new(192, 0, 2, 1);
        let peer = Ipv4Addr::new(192, 0, 2, 2);
        let mut tcp = TcpSegment::new(1234, 80, 2, 47, 0);
        tcp.checksum = tcp.compute_checksum(inside.into(), peer.into());
        let udp = UdpDatagram::new(1234, 53, vec![1, 2, 3]);
        for (proto, b) in [
            (Icmp, Icmpv4::echo_request(1234, 1, vec![1]).encode()),
            (
                Udp,
                udp.clone()
                    .with_checksum(inside.into(), peer.into())
                    .encode(),
            ),
            (Udp, udp.encode()),
            (Tcp, tcp.encode()),
        ] {
            let mut p = Ipv4Packet::new(inside, peer, proto, b);
            let original = p.encode();
            rewrite(&mut p, Side::Source, outside, Some(40001)).unwrap();
            assert_eq!(endpoints(&p, Side::Source).unwrap().0, 40001);
            rewrite(&mut p, Side::Source, inside, Some(1234)).unwrap();
            assert_eq!(p.encode(), original);
            p.more_fragments = true;
            assert!(rewrite(&mut p, Side::Source, outside, None).is_err());
        }
    }
    #[test]
    fn short_and_corrupt_echo_cannot_be_rewritten() {
        for len in 0..8 {
            let mut b = vec![0; len];
            if len >= 4 {
                b[2..4].fill(255);
            }
            assert!(Icmpv4::decode(&b).is_err());
        }
        let mut b = Icmpv4::echo_request(3, 1, vec![]).encode();
        b[5] ^= 1;
        let mut p = Ipv4Packet::new(Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST, Icmp, b);
        assert!(rewrite(&mut p, Side::Source, Ipv4Addr::UNSPECIFIED, Some(5)).is_err());
        assert_eq!(p.src, Ipv4Addr::LOCALHOST);
    }
}
