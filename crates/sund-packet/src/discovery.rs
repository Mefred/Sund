//! Small CDPv2 and LLDP Ethernet profiles. Never trust a peer's TLV length.
use crate::{
    EtherType, Frame, MacAddr,
    checksum::{checksum_ok, internet_checksum},
};
const SNAP: [u8; 8] = [0xaa, 0xaa, 3, 0, 0, 12, 0x20, 0];
const CDP: MacAddr = MacAddr([1, 0, 12, 204, 204, 204]);
const LLDP: MacAddr = MacAddr([1, 128, 194, 0, 0, 14]);
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Cdp,
    Lldp,
}
impl Protocol {
    pub const ALL: [Self; 2] = [Self::Cdp, Self::Lldp];
    pub fn name(self) -> &'static str {
        match self {
            Self::Cdp => "CDP",
            Self::Lldp => "LLDP",
        }
    }
    pub fn classify(f: &Frame) -> Option<Self> {
        match f.dst {
            LLDP => Some(Self::Lldp),
            CDP if f.payload.starts_with(&SNAP) => Some(Self::Cdp),
            _ => None,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement<'a> {
    pub system: &'a str,
    pub port: &'a str,
    pub ttl: u16,
    pub router: bool,
}
fn cdp(b: &mut Vec<u8>, kind: u16, value: &[u8]) {
    b.extend(kind.to_be_bytes());
    b.extend(((value.len() + 4) as u16).to_be_bytes());
    b.extend(value);
}
fn lldp(b: &mut Vec<u8>, kind: u16, value: &[u8]) {
    b.extend(((kind << 9) | value.len() as u16).to_be_bytes());
    b.extend(value);
}
fn text(b: &[u8]) -> Option<&str> {
    std::str::from_utf8(b)
        .ok()
        .filter(|s| !s.is_empty() && s.len() <= 255 && !s.chars().any(char::is_control))
}
impl<'a> Advertisement<'a> {
    pub fn frame(&self, p: Protocol, src: MacAddr) -> Option<Frame> {
        text(self.system.as_bytes())?;
        text(self.port.as_bytes())?;
        let mut b = vec![];
        Some(match p {
            Protocol::Cdp => {
                b.extend(SNAP);
                b.extend([2, u8::try_from(self.ttl).ok()?, 0, 0]);
                cdp(&mut b, 1, self.system.as_bytes());
                cdp(&mut b, 3, self.port.as_bytes());
                cdp(
                    &mut b,
                    4,
                    &(if self.router { 1u32 } else { 8 }).to_be_bytes(),
                );
                cdp(&mut b, 6, b"Sund");
                let sum = internet_checksum(&b[8..]);
                b[10..12].copy_from_slice(&sum.to_be_bytes());
                Frame::new(CDP, src, EtherType::Other(b.len() as u16), b)
            }
            Protocol::Lldp => {
                lldp(&mut b, 1, &[&[7u8][..], self.system.as_bytes()].concat());
                lldp(&mut b, 2, &[&[5u8][..], self.port.as_bytes()].concat());
                lldp(&mut b, 3, &self.ttl.to_be_bytes());
                lldp(&mut b, 5, self.system.as_bytes());
                let caps = if self.router { 16 } else { 4 };
                lldp(&mut b, 7, &[0, caps, 0, caps]);
                lldp(&mut b, 0, &[]);
                Frame::new(LLDP, src, EtherType::Other(0x88cc), b)
            }
        })
    }
    pub fn parse(f: &'a Frame) -> Option<Self> {
        if !f.vlans.is_empty() || !f.src.is_unicast() || f.src.0 == [0; 6] {
            return None;
        }
        let (mut system, mut port, mut router) = (None, None, false);
        let mut b = f.payload.as_slice();
        let ttl = match Protocol::classify(f)? {
            Protocol::Cdp => {
                let EtherType::Other(n) = f.ethertype else {
                    return None;
                };
                if !(12..=1500).contains(&n) {
                    return None;
                }
                b = b.get(8..n as usize)?;
                if b[0] != 2 || !checksum_ok(b) {
                    return None;
                }
                let ttl = b[1] as u16;
                b = &b[4..];
                while !b.is_empty() {
                    let header = b.get(..4)?;
                    let kind = u16::from_be_bytes([header[0], header[1]]);
                    let len = u16::from_be_bytes([header[2], header[3]]) as usize;
                    let value = b.get(4..len)?;
                    match kind {
                        1 => system = Some(text(value)?),
                        3 => port = Some(text(value)?),
                        4 => router = u32::from_be_bytes(value.try_into().ok()?) & 1 != 0,
                        _ => {}
                    }
                    b = &b[len..];
                }
                ttl
            }
            Protocol::Lldp => {
                if f.ethertype != EtherType::Other(0x88cc) {
                    return None;
                }
                let mut ttl = None;
                for i in 1..=128 {
                    let h = u16::from_be_bytes(b.get(..2)?.try_into().ok()?);
                    let (kind, n) = (h >> 9, (h & 511) as usize);
                    if (i <= 3 && kind != i) || (i > 3 && (1..=3).contains(&kind)) {
                        return None;
                    }
                    let v = b.get(2..2 + n)?;
                    b = &b[2 + n..];
                    match kind {
                        0 if n == 0 => {
                            return Some(Self {
                                system: system?,
                                port: port?,
                                ttl: ttl?,
                                router,
                            });
                        }
                        0 => return None,
                        1 => {
                            if v.len() < 2 {
                                return None;
                            }
                            if v[0] == 7 {
                                system = Some(text(&v[1..])?)
                            }
                        }
                        2 => port = Some(text(v.get(1..)?)?),
                        3 => ttl = Some(u16::from_be_bytes(v.try_into().ok()?)),
                        5 => system = Some(text(v)?),
                        7 if n == 4 => router = v[3] & 16 != 0,
                        _ => {}
                    }
                }
                return None;
            }
        };
        Some(Self {
            system: system?,
            port: port?,
            ttl,
            router,
        })
    }
}
#[test]
fn discovery_round_trip_and_truncation() {
    for p in Protocol::ALL {
        let a = Advertisement {
            system: "Edge7",
            port: "GigabitEthernet0/1",
            ttl: 120,
            router: true,
        };
        let f = a.frame(p, MacAddr([2, 0, 0, 0, 0, 1])).unwrap();
        assert_eq!(Advertisement::parse(&f), Some(a));
        for n in 0..f.payload.len() {
            let mut short = f.clone();
            short.payload.truncate(n);
            assert!(Advertisement::parse(&short).is_none());
        }
        let mut corrupt = f;
        corrupt.payload[0] ^= 32;
        assert!(Advertisement::parse(&corrupt).is_none());
    }
}
