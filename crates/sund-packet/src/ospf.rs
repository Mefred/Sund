//! RFC 2328 single-area subset. Null authentication, one LSA per update.
use crate::checksum::internet_checksum;
use std::net::Ipv4Addr as Ip;

pub const GROUP: Ip = Ip::new(224, 0, 0, 5);
pub const MAC: crate::MacAddr = crate::MacAddr([1, 0, 94, 0, 0, 5]);
pub const ALL_DR: Ip = Ip::new(224, 0, 0, 6);
pub const ALL_DR_MAC: crate::MacAddr = crate::MacAddr([1, 0, 94, 0, 0, 6]);
pub const MAX_LINKS: usize = 119;
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Link {
    Transit { dr: Ip, local: Ip, cost: u16 },
    Peer { router: Ip, local: Ip, cost: u16 },
    Stub { network: Ip, mask: Ip, cost: u16 },
}
/// LS type, link-state ID and advertising router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Router(Ip),
    Network(Ip, Ip),
}
impl Key {
    pub fn header(h: &[u8; 20]) -> Option<Self> {
        Self::parse(h[3], ip(&h[4..]), ip(&h[8..]))
    }
    fn parse(kind: u8, id: Ip, origin: Ip) -> Option<Self> {
        if !valid_id(id) || !valid_id(origin) {
            return None;
        }
        match kind {
            1 if id == origin => Some(Self::Router(id)),
            2 => Some(Self::Network(id, origin)),
            _ => None,
        }
    }
    fn fields(self) -> (u8, Ip, Ip) {
        match self {
            Self::Router(id) => (1, id, id),
            Self::Network(id, origin) => (2, id, origin),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitNetwork {
    pub dr: Ip,
    pub mask: Ip,
    pub attached: Vec<Ip>,
}
impl TransitNetwork {
    fn valid(&self, origin: Ip) -> bool {
        valid_id(self.dr)
            && self.mask.to_bits().leading_ones() == self.mask.to_bits().count_ones()
            && self.attached.len() <= MAX_LINKS
            && self.attached.contains(&origin)
            && self.attached.iter().copied().all(valid_id)
            && self
                .attached
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.attached.len()
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lsa {
    pub network: Option<TransitNetwork>,
    pub origin: Ip,
    pub sequence: i32,
    pub age: u16,
    pub links: Vec<Link>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    pub sequence: u32,
    pub flags: u8,
    pub headers: Vec<[u8; 20]>,
}
pub const PAGE: usize = 72;
pub const INIT: u8 = 4;
pub const MORE: u8 = 2;
pub const MASTER: u8 = 1;
fn valid_id(id: Ip) -> bool {
    !id.is_unspecified() && !id.is_multicast() && !id.is_broadcast()
}
impl Description {
    fn valid(&self) -> bool {
        self.flags <= 7
            && (self.flags & INIT == 0 || (self.flags == 7 && self.headers.is_empty()))
            && self.headers.len() <= PAGE
            && self.headers.iter().all(|h| {
                let n = usize::from(short(&h[18..]));
                h[2] == 2
                    && Key::header(h).is_some()
                    && valid_id(ip(&h[8..]))
                    && short(h) <= 3600
                    && short(&h[16..]) != 0
                    && h[12..16] != i32::MIN.to_be_bytes()
                    && (24..=24 + 12 * MAX_LINKS).contains(&n)
                    && if h[3] == 1 {
                        n % 12 == 0
                    } else {
                        (28..=24 + 4 * MAX_LINKS).contains(&n) && n.is_multiple_of(4)
                    }
            })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Description(Description),
    Request(Vec<Key>),
    Hello {
        mask: Ip,
        priority: u8,
        dr: Ip,
        bdr: Ip,
        hello: u16,
        dead: u32,
        seen: Vec<Ip>,
    },
    Update(Lsa),
    Ack([u8; 20]),
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub router: Ip,
    pub area: u32,
    pub message: Message,
}

fn ip(b: &[u8]) -> Ip {
    Ip::new(b[0], b[1], b[2], b[3])
}
fn short(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn sums(b: &[u8]) -> (i32, i32) {
    b[2..].iter().fold((0, 0), |(a, c), &x| {
        let a = (a + i32::from(x)) % 255;
        (a, (c + a) % 255)
    })
}
impl Lsa {
    pub fn key(&self) -> Key {
        self.network.as_ref().map_or(Key::Router(self.origin), |n| {
            Key::Network(n.dr, self.origin)
        })
    }
    fn encode(&self) -> Option<Vec<u8>> {
        if self.links.len() > MAX_LINKS {
            return None;
        }
        let n = 24
            + if let Some(net) = &self.network {
                if !self.links.is_empty() || !net.valid(self.origin) {
                    return None;
                }
                4 * net.attached.len()
            } else {
                12 * self.links.len()
            };
        let mut b = Vec::with_capacity(n);
        b.extend(self.age.to_be_bytes());
        let (kind, id, _) = self.key().fields();
        b.extend([2, kind]);
        b.extend(id.octets());
        b.extend(self.origin.octets());
        b.extend(self.sequence.to_be_bytes());
        b.extend([0, 0]);
        b.extend((n as u16).to_be_bytes());
        if let Some(net) = &self.network {
            b.extend(net.mask.octets());
            for id in &net.attached {
                b.extend(id.octets());
            }
        } else {
            b.extend([0, 0]);
            b.extend((self.links.len() as u16).to_be_bytes());
            for link in &self.links {
                let (id, data, kind, cost) = match *link {
                    Link::Transit { dr, local, cost } => (dr, local, 2, cost),
                    Link::Peer {
                        router,
                        local,
                        cost,
                    } => (router, local, 1, cost),
                    Link::Stub {
                        network,
                        mask,
                        cost,
                    } => (network, mask, 3, cost),
                };
                b.extend(id.octets());
                b.extend(data.octets());
                b.extend([kind, 0]);
                b.extend(cost.to_be_bytes());
            }
        }
        // LS age is excluded. Solve for the two check octets at offsets 16 and 17.
        let (a, c) = sums(&b);
        let x = ((n as i32 - 17) * a - c - 1).rem_euclid(255) + 1;
        b[16] = x as u8;
        b[17] = (-a - x - 1).rem_euclid(255) as u8 + 1;
        Some(b)
    }
    pub fn header(&self) -> Option<[u8; 20]> {
        self.encode()?[..20].try_into().ok()
    }
    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 24
            || b.len() > 24 + 12 * MAX_LINKS
            || b[2] != 2
            || Key::parse(b[3], ip(&b[4..]), ip(&b[8..])).is_none()
            || short(&b[18..]) as usize != b.len()
            || (b[3] == 1 && 24 + 12 * usize::from(short(&b[22..])) != b.len())
            || sums(b) != (0, 0)
            || short(b) > 3600
            || short(&b[16..]) == 0
        {
            return None;
        }
        let sequence = i32::from_be_bytes(b[12..16].try_into().ok()?);
        if sequence == i32::MIN {
            return None;
        }
        if b[3] == 2 {
            if !b.len().is_multiple_of(4) {
                return None;
            }
            let origin = ip(&b[8..]);
            let network = TransitNetwork {
                dr: ip(&b[4..]),
                mask: ip(&b[20..]),
                attached: b[24..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .copied()
                    .map(Ip::from)
                    .collect(),
            };
            return network.valid(origin).then_some(Self {
                origin,
                sequence,
                age: short(b),
                links: vec![],
                network: Some(network),
            });
        }
        let mut links = vec![];
        for item in b[24..].as_chunks::<12>().0 {
            let (id, data, cost) = (ip(item), ip(&item[4..]), short(&item[10..]));
            if item[9] != 0 || (cost == 0 && !(item[8] == 3 && data == Ip::BROADCAST)) {
                return None;
            }
            links.push(match item[8] {
                2 if valid_id(id) && valid_id(data) => Link::Transit {
                    dr: id,
                    local: data,
                    cost,
                },
                1 => Link::Peer {
                    router: id,
                    local: data,
                    cost,
                },
                3 if u32::from(data).leading_ones() == u32::from(data).count_ones()
                    && u32::from(id) & !u32::from(data) == 0 =>
                {
                    Link::Stub {
                        network: id,
                        mask: data,
                        cost,
                    }
                }
                _ => return None,
            });
        }
        Some(Self {
            network: None,
            origin: ip(&b[4..]),
            sequence,
            age: short(b),
            links,
        })
    }
}
impl Packet {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let mut b = vec![2, 0, 0, 0];
        b.extend(self.router.octets());
        b.extend(self.area.to_be_bytes());
        b.resize(24, 0);
        match &self.message {
            Message::Hello {
                mask,
                priority,
                dr,
                bdr,
                hello,
                dead,
                seen,
            } => {
                b[1] = 1;
                b.extend(mask.octets());
                if *hello == 0 || *dead == 0 {
                    return None;
                }
                b.extend(hello.to_be_bytes());
                b.extend([2, *priority]);
                b.extend(dead.to_be_bytes());
                b.extend(dr.octets());
                b.extend(bdr.octets());
                if seen.len() > MAX_LINKS {
                    return None;
                }
                for peer in seen {
                    b.extend(peer.octets());
                }
            }
            Message::Description(d) => {
                if !d.valid() {
                    return None;
                }
                b[1] = 2;
                b.extend(1500u16.to_be_bytes());
                b.extend([2, d.flags]);
                b.extend(d.sequence.to_be_bytes());
                for h in &d.headers {
                    b.extend(h);
                }
            }
            Message::Request(ids) => {
                if ids.is_empty() || ids.len() > 121 {
                    return None;
                }
                b[1] = 3;
                for id in ids {
                    let (kind, id, origin) = id.fields();
                    if !valid_id(id) || !valid_id(origin) {
                        return None;
                    }
                    b.extend(u32::from(kind).to_be_bytes());
                    b.extend(id.octets());
                    b.extend(origin.octets());
                }
            }
            Message::Update(lsa) => {
                b[1] = 4;
                b.extend(1u32.to_be_bytes());
                b.extend(lsa.encode()?);
            }
            Message::Ack(header) => {
                b[1] = 5;
                b.extend(header);
            }
        }
        let n = b.len() as u16;
        b[2..4].copy_from_slice(&n.to_be_bytes());
        let sum = internet_checksum(&b);
        b[12..14].copy_from_slice(&sum.to_be_bytes());
        Some(b)
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 24
            || b.len() > 1480
            || b[0] != 2
            || short(&b[2..]) as usize != b.len()
            || b[14..24] != [0; 10]
            || internet_checksum(b) != 0
        {
            return None;
        }
        let router = ip(&b[4..]);
        if router.is_unspecified() || router.is_multicast() || router.is_broadcast() {
            return None;
        }
        let area = u32::from_be_bytes(b[8..12].try_into().ok()?);
        let message = match b[1] {
            1 if (44..=44 + 4 * MAX_LINKS).contains(&b.len())
                && b.len().is_multiple_of(4)
                && short(&b[28..]) != 0
                && b[30] == 2
                && b[32..36] != [0; 4] =>
            {
                Message::Hello {
                    mask: ip(&b[24..]),
                    priority: b[31],
                    dr: ip(&b[36..]),
                    bdr: ip(&b[40..]),
                    hello: short(&b[28..]),
                    dead: u32::from_be_bytes(b[32..36].try_into().ok()?),
                    seen: b[44..]
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .copied()
                        .map(Ip::from)
                        .collect(),
                }
            }
            2 if b.len() >= 32
                && (b.len() - 32).is_multiple_of(20)
                && short(&b[24..]) <= 1500
                && b[26] == 2 =>
            {
                let d = Description {
                    sequence: u32::from_be_bytes(b[28..32].try_into().ok()?),
                    flags: b[27],
                    headers: b[32..].as_chunks::<20>().0.to_vec(),
                };
                if !d.valid() {
                    return None;
                }
                Message::Description(d)
            }
            3 if b.len() > 24 && (b.len() - 24).is_multiple_of(12) => {
                let mut ids = Vec::new();
                for r in b[24..].as_chunks::<12>().0 {
                    let id = ip(&r[4..]);
                    if r[..3] != [0; 3] {
                        return None;
                    }
                    ids.push(Key::parse(r[3], id, ip(&r[8..]))?);
                }
                Message::Request(ids)
            }
            4 if b.get(24..28)? == [0, 0, 0, 1] => Message::Update(Lsa::decode(&b[28..])?),
            5 if b.len() == 44 => Message::Ack(b[24..].try_into().ok()?),
            _ => return None,
        };
        Some(Self {
            router,
            area,
            message,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn messages_and_corruption() {
        let router = Ip::new(1, 1, 1, 1);
        let mask = Ip::new(255, 255, 255, 0);
        let mut lsa = Lsa {
            network: None,
            origin: router,
            sequence: i32::MIN + 1,
            age: 10,
            links: vec![],
        };
        for n in 0..=MAX_LINKS {
            let p = Packet {
                router,
                area: 0,
                message: Message::Update(lsa.clone()),
            };
            let mut b = p.encode().unwrap();
            assert_eq!(Packet::decode(&b), Some(p));
            assert!(Packet::decode(&b[..b.len() - 1]).is_none());
            b[40] ^= 1;
            b[12..14].fill(0);
            let sum = internet_checksum(&b);
            b[12..14].copy_from_slice(&sum.to_be_bytes());
            assert!(Packet::decode(&b).is_none());
            lsa.links.push(Link::Stub {
                network: Ip::new(10, 0, n as u8, 0),
                mask,
                cost: 1,
            });
        }
        assert!(lsa.encode().is_none());
        lsa.links.clear();
        for message in [
            Message::Request(vec![]),
            Message::Request(vec![Key::Router(router); 122]),
            Message::Description(Description {
                sequence: 0,
                flags: 7,
                headers: vec![lsa.header().unwrap()],
            }),
            Message::Description(Description {
                sequence: 0,
                flags: 0,
                headers: vec![lsa.header().unwrap(); PAGE + 1],
            }),
        ] {
            assert!(
                Packet {
                    router,
                    area: 0,
                    message
                }
                .encode()
                .is_none()
            );
        }
        for message in [
            Message::Hello {
                mask,
                priority: 0,
                dr: Ip::UNSPECIFIED,
                bdr: Ip::UNSPECIFIED,
                hello: 10,
                dead: 40,
                seen: vec![],
            },
            Message::Hello {
                mask,
                priority: 5,
                dr: router,
                bdr: Ip::new(10, 0, 0, 8),
                hello: 2,
                dead: 8,
                seen: vec![router, Ip::new(10, 0, 0, 8)],
            },
            Message::Description(Description {
                sequence: 31,
                flags: MASTER | MORE,
                headers: vec![lsa.header().unwrap(); PAGE],
            }),
            Message::Request(vec![Key::Router(router); 121]),
            Message::Ack(lsa.header().unwrap()),
        ] {
            let p = Packet {
                router,
                area: 1,
                message,
            };
            let b = p.encode().unwrap();
            assert_eq!(Packet::decode(&b), Some(p));
            for n in 0..b.len() {
                assert!(Packet::decode(&b[..n]).is_none());
            }
        }
    }
}

#[test]
fn network_advertisement_and_router_with_same_id_are_distinct() {
    let router = Ip::new(192, 0, 2, 1);
    let mut lsa = Lsa {
        origin: router,
        sequence: i32::MIN + 1,
        age: 1,
        links: vec![],
        network: Some(TransitNetwork {
            dr: router,
            mask: Ip::new(255, 255, 255, 0),
            attached: vec![router, Ip::new(192, 0, 2, 2)],
        }),
    };
    let header = lsa.header().unwrap();
    assert_eq!(header[3], 2);
    let mut bad = lsa.encode().unwrap();
    bad[25] ^= 1;
    assert!(Lsa::decode(&bad).is_none());
    for message in [
        Message::Description(Description {
            flags: 0,
            sequence: 1,
            headers: vec![header],
        }),
        Message::Request(vec![lsa.key(), Key::Router(router)]),
        Message::Update(lsa.clone()),
    ] {
        let packet = Packet {
            router,
            area: 0,
            message,
        };
        assert_eq!(Packet::decode(&packet.encode().unwrap()), Some(packet));
    }
    lsa.network.as_mut().unwrap().attached.push(router);
    assert!(lsa.encode().is_none());
}
