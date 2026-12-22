//! Sund switch-control profiles. SNAP separates these from PAgP traffic
//! sharing the same multicast MAC. Only Ethernet VLANs are advertised.
use crate::{EtherType, Frame, MacAddr, pagp::GROUP};
const DTP: [u8; 8] = [170, 170, 3, 0, 0, 12, 32, 4];
const VTP: [u8; 8] = [170, 170, 3, 0, 0, 12, 32, 3];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    Access,
    Trunk,
    Auto,
    Desirable,
}
impl Offer {
    pub fn name(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Trunk => "trunk",
            Self::Auto => "auto",
            Self::Desirable => "desirable",
        }
    }
    pub fn accepts(self, peer: Self) -> bool {
        matches!(peer, Self::Trunk | Self::Desirable)
            || self == Self::Desirable && peer == Self::Auto
    }
    pub fn frame(self, src: MacAddr, domain: &str) -> Frame {
        let mut data = DTP.to_vec();
        // DTP version 1. Domain, status, encapsulation and neighbor TLVs.
        data.extend([1, 0, 1, 0, (5 + domain.len()) as u8]);
        data.extend(domain.as_bytes());
        data.extend([
            0,
            0,
            2,
            0,
            5,
            match self {
                Self::Access => 2,
                Self::Trunk => 1,
                Self::Auto => 4,
                Self::Desirable => 3,
            },
            0,
            3,
            0,
            5,
            0xa5,
            0,
            4,
            0,
            10,
        ]);
        data.extend(src.0);
        control(src, data)
    }
}
fn control(src: MacAddr, data: Vec<u8>) -> Frame {
    Frame::new(GROUP, src, EtherType::Other(data.len() as u16), data)
}

pub fn advertisements(
    src: MacAddr,
    domain: &str,
    rev: u32,
    vlans: &std::collections::BTreeMap<u16, String>,
) -> Vec<Frame> {
    let mut chunks = vec![vec![]];
    for (&v, name) in vlans.range(1..=1005) {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 32 {
            return vec![];
        }
        let n = (12 + bytes.len()).next_multiple_of(4);
        if chunks.last().unwrap().len() + n > 1400 {
            chunks.push(vec![])
        }
        let entry = chunks.last_mut().unwrap();
        entry.extend([n as u8, 0, 1, bytes.len() as u8]);
        entry.extend(v.to_be_bytes());
        entry.extend(1500u16.to_be_bytes());
        entry.extend((100000 + v as u32).to_be_bytes());
        entry.extend(bytes);
        entry.resize(entry.len().next_multiple_of(4), 0);
    }
    let header = |kind, seq| {
        let mut data = VTP.to_vec();
        data.extend([2, kind, seq, domain.len() as u8]);
        data.extend(domain.as_bytes());
        data.resize(44, 0);
        data.extend(rev.to_be_bytes());
        data
    };
    let mut summary = header(1, chunks.len() as u8);
    summary.resize(80, 0);
    let mut out = vec![control(src, summary)];
    for (i, chunk) in chunks.into_iter().enumerate() {
        let mut data = header(2, i as u8 + 1);
        data.extend(chunk);
        out.push(control(src, data));
    }
    out
}
#[derive(Debug)]
pub enum Message<'a> {
    Offer(&'a str, Offer),
    Summary(&'a str, u32, u8),
    Subset(&'a str, u32, u8, Vec<(u16, &'a str)>),
}
impl<'a> Message<'a> {
    pub fn parse(f: &'a Frame) -> Option<Self> {
        if f.dst != GROUP || !f.src.is_unicast() || !f.vlans.is_empty() {
            return None;
        }
        let EtherType::Other(n @ 1..=1500) = f.ethertype else {
            return None;
        };
        let b = f.payload.get(..n as usize)?;
        if b.starts_with(&DTP) {
            let mut tail = b.get(9..)?;
            if b[8] != 1 {
                return None;
            }
            let mut domain = None;
            let mut mode = None;
            let mut peer = false;
            while !tail.is_empty() {
                let len = u16::from_be_bytes(tail.get(2..4)?.try_into().ok()?) as usize;
                let data = tail.get(4..len)?;
                match u16::from_be_bytes([tail[0], tail[1]]) {
                    1 if data.len() <= 33 => {
                        domain = Some(std::str::from_utf8(data.strip_suffix(&[0])?).ok()?)
                    }
                    2 if data.len() == 1 => {
                        mode = Some(match data[0] & 7 {
                            1 => Offer::Trunk,
                            2 => Offer::Access,
                            3 => Offer::Desirable,
                            4 => Offer::Auto,
                            _ => return None,
                        })
                    }
                    4 => peer = data == f.src.0,
                    _ => {}
                }
                tail = &tail[len..];
            }
            return peer.then_some(Self::Offer(domain?, mode?));
        }
        if !b.starts_with(&VTP)
            || b.len() < 48
            || b[8] != 2
            || !(1..=32).contains(&b[11])
            || !(1..=64).contains(&b[10])
        {
            return None;
        }
        let domain = std::str::from_utf8(&b[12..12 + b[11] as usize]).ok()?;
        let rev = u32::from_be_bytes(b[44..48].try_into().ok()?);
        if b[9] == 1 && b.len() == 80 {
            return Some(Self::Summary(domain, rev, b[10]));
        }
        if b[9] != 2 {
            return None;
        }
        let mut tail = &b[48..];
        let mut entries = vec![];
        while !tail.is_empty() {
            let len = tail[0] as usize;
            let row = tail.get(..len)?;
            if len < 16
                || !len.is_multiple_of(4)
                || row[1..3] != [0, 1]
                || !(1..=32).contains(&row[3])
            {
                return None;
            }
            let v = u16::from_be_bytes([row[4], row[5]]);
            if !(1..=1005).contains(&v) {
                return None;
            }
            let name = std::str::from_utf8(row.get(12..12 + row[3] as usize)?).ok()?;
            if name.chars().any(char::is_control) {
                return None;
            }
            entries.push((v, name));
            tail = &tail[len..];
        }
        Some(Self::Subset(domain, rev, b[10], entries))
    }
    pub fn summary(&self) -> String {
        match self {
            Self::Offer(d, o) => format!("DTP {} domain {d}", o.name()),
            Self::Summary(d, r, n) => format!("VTP summary domain {d} revision {r} subsets {n}"),
            Self::Subset(d, r, i, v) => {
                format!("VTP subset {i} domain {d} revision {r} VLANs {}", v.len())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn controls_validate_truncation_and_multipacket_database() {
        let src = MacAddr([2, 1, 1, 1, 1, 1]);
        let vlans = (1..=1005).map(|v| (v, format!("V{v:031}"))).collect();
        let packets = advertisements(src, "Ocean", 9, &vlans);
        assert!(packets.len() > 2);
        let mut count = 0;
        for (i, p) in packets.iter().enumerate() {
            assert!(p.payload.len() <= 1500);
            match Message::parse(p).unwrap() {
                Message::Summary("Ocean", 9, n) => assert_eq!(n as usize, packets.len() - 1),
                Message::Subset("Ocean", 9, seq, entries) => {
                    assert_eq!(seq as usize, i);
                    count += entries.len();
                }
                _ => panic!(),
            }
        }
        assert_eq!(count, 1005);
        for mut f in [
            packets[0].clone(),
            packets[1].clone(),
            Offer::Auto.frame(src, "Ocean"),
        ] {
            assert!(Message::parse(&f).is_some());
            while f.payload.pop().is_some() {
                assert!(Message::parse(&f).is_none());
            }
        }
    }
    #[test]
    fn stacked_tag_round_trip_and_truncated_tag() {
        let mut f = Offer::Trunk.frame(MacAddr([2, 1, 2, 3, 4, 5]), "Ocean");
        f.vlans = vec![crate::VlanTag::new(200), crate::VlanTag::new(37)];
        f.payload.resize(64, 0);
        let b = f.encode();
        assert_eq!(&b[12..20], &[0x88, 0xa8, 0, 200, 0x81, 0, 0, 37]);
        assert_eq!(Frame::decode(&b).unwrap(), f);
        for n in 14..22 {
            assert!(Frame::decode(&b[..n]).is_err());
        }
    }
}
