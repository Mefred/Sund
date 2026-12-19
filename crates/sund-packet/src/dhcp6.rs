//! Direct DHCPv6 exchanges with Ethernet DUID-LL and one IA_NA.
use crate::{MacAddr, ipv6::Packet, udp::UdpDatagram};
use std::net::Ipv6Addr as Ip;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Solicit = 1,
    Advertise = 2,
    Request = 3,
    Renew = 5,
    Rebind = 6,
    Reply = 7,
    Decline = 9,
}
impl Kind {
    pub fn response(self) -> bool {
        matches!(self, Self::Advertise | Self::Reply)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    pub kind: Kind,
    pub xid: u32,
    pub client: MacAddr,
    pub server: Option<MacAddr>,
    pub iaid: u32,
    pub address: Option<Ip>,
    pub t1: u32,
    pub t2: u32,
    pub preferred: u32,
    pub valid: u32,
}
fn option(b: &mut Vec<u8>, code: u16, value: &[u8]) {
    b.extend(code.to_be_bytes());
    b.extend((value.len() as u16).to_be_bytes());
    b.extend(value);
}
fn number(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}
impl Message {
    pub fn packet(self, src: Ip, dst: Ip) -> Packet {
        let mut b = self.xid.to_be_bytes().to_vec();
        b[0] = self.kind as u8;
        for (code, id) in [(1, Some(self.client)), (2, self.server)] {
            if let Some(mac) = id {
                let mut duid = vec![0, 3, 0, 1];
                duid.extend(mac.0);
                option(&mut b, code, &duid);
            }
        }
        if !self.kind.response() {
            option(&mut b, 8, &[0, 0]);
        }
        let mut ia = self.iaid.to_be_bytes().to_vec();
        ia.extend(self.t1.to_be_bytes());
        ia.extend(self.t2.to_be_bytes());
        if let Some(ip) = self.address {
            let mut addr = ip.octets().to_vec();
            addr.extend(self.preferred.to_be_bytes());
            addr.extend(self.valid.to_be_bytes());
            option(&mut ia, 5, &addr);
        }
        option(&mut b, 3, &ia);
        let (from, to) = if self.kind.response() {
            (547, 546)
        } else {
            (546, 547)
        };
        let data = UdpDatagram::new(from, to, b)
            .with_checksum(src.into(), dst.into())
            .encode();
        Packet {
            src,
            dst,
            next: 17,
            hops: 1,
            class_flow: 0,
            data,
        }
    }
    pub fn decode(p: &Packet) -> Option<Self> {
        if p.next != 17
            || p.data.len() > 1232
            || !matches!(p.data.get(..4)?, [2, 34, 2, 35] | [2, 35, 2, 34])
        {
            return None;
        }
        let udp = UdpDatagram::decode(&p.data).ok()?;
        if udp.wire_len() != p.data.len()
            || udp.checksum == 0
            || !udp.verify_checksum(p.src.into(), p.dst.into())
        {
            return None;
        }
        let b = &udp.payload;
        let kind = match *b.first()? {
            1 => Kind::Solicit,
            2 => Kind::Advertise,
            3 => Kind::Request,
            5 => Kind::Renew,
            6 => Kind::Rebind,
            7 => Kind::Reply,
            9 => Kind::Decline,
            _ => return None,
        };
        if kind.response() != (udp.src_port == 547) {
            return None;
        }
        let mut rest = b.get(4..)?;
        let (mut client, mut server, mut ia) = (None, None, None);
        while !rest.is_empty() {
            let code = u16::from_be_bytes(rest.get(..2)?.try_into().ok()?);
            let len = u16::from_be_bytes(rest.get(2..4)?.try_into().ok()?) as usize;
            let value = rest.get(4..4 + len)?;
            rest = &rest[4 + len..];
            match code {
                1 | 2 => {
                    if value.get(..4)? != [0, 3, 0, 1] {
                        return None;
                    }
                    let id = MacAddr(value[4..].try_into().ok()?);
                    let slot = if code == 1 { &mut client } else { &mut server };
                    if !id.is_unicast() || id.0 == [0; 6] || slot.replace(id).is_some() {
                        return None;
                    }
                }
                3 => {
                    if ia.replace(value).is_some() {
                        return None;
                    }
                }
                8 if len == 2 => {}
                _ => return None,
            }
        }
        let a = ia?;
        if server.is_none() != matches!(kind, Kind::Solicit | Kind::Rebind) {
            return None;
        }
        let (address, preferred, valid) = match a.len() {
            12 if kind == Kind::Solicit => (None, 0, 0),
            40 if kind != Kind::Solicit && a[12..16] == [0, 5, 0, 24] => {
                let ip = Ip::from(<[u8; 16]>::try_from(&a[16..32]).ok()?);
                if ip.is_multicast()
                    || ip.is_unspecified()
                    || ip.is_unicast_link_local()
                    || ip.is_loopback()
                {
                    return None;
                }
                (Some(ip), number(&a[32..]), number(&a[36..]))
            }
            _ => return None,
        };
        let (t1, t2) = (number(&a[4..]), number(&a[8..]));
        if kind.response()
            && !(0 < t1 && t1 < t2 && t2 < valid && preferred <= valid && preferred >= t1)
        {
            return None;
        }
        Some(Self {
            kind,
            xid: number(b) & 0xffffff,
            client: client?,
            server,
            iaid: number(a),
            address,
            t1,
            t2,
            preferred,
            valid,
        })
    }
}
#[test]
fn roundtrip_and_reject_invalid_wire_data() {
    let src = "fe80::1".parse().unwrap();
    let dst = "fe80::2".parse().unwrap();
    let mut m = Message {
        kind: Kind::Reply,
        xid: 0xabcdef,
        client: MacAddr([2, 1, 2, 3, 4, 5]),
        server: Some(MacAddr([2, 5, 4, 3, 2, 1])),
        iaid: 42,
        address: Some("2001:db8::10".parse().unwrap()),
        preferred: 90,
        valid: 120,
        t1: 60,
        t2: 96,
    };
    let p = m.packet(src, dst);
    assert_eq!(Message::decode(&p), Some(m));
    for i in 0..p.data.len() {
        let mut bad = p.clone();
        bad.data[i] ^= 1;
        assert_eq!(Message::decode(&bad), None);
        bad.data.truncate(i);
        assert_eq!(Message::decode(&bad), None);
    }
    m.t2 = 121;
    assert!(Message::decode(&m.packet(src, dst)).is_none());
    m.kind = Kind::Solicit;
    m.address = None;
    assert!(Message::decode(&m.packet(src, dst)).is_none());
}
