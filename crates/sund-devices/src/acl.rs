//! Ordered IPv4 packet filters. ACL state is allocated only for routers using it.
use std::{collections::BTreeMap, fmt, net::Ipv4Addr};
use sund_packet::ipv4::{Ipv4Packet, Ipv4Protocol};
use sund_sim::{LogKind, NetCtx};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Direction {
    In,
    Out,
}
impl Direction {
    pub fn name(self) -> &'static str {
        match self {
            Self::In => "in",
            Self::Out => "out",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Address {
    ip: Ipv4Addr,
    wild: Ipv4Addr,
}
impl Address {
    const ANY: Self = Self {
        ip: Ipv4Addr::UNSPECIFIED,
        wild: Ipv4Addr::BROADCAST,
    };
    fn matches(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) ^ u32::from(self.ip)) & !u32::from(self.wild) == 0
    }
}
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.wild.is_broadcast() {
            write!(f, "any")
        } else if self.wild.is_unspecified() {
            write!(f, "host {}", self.ip)
        } else {
            write!(f, "{} {}", self.ip, self.wild)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub permit: bool,
    src: Address,
    dst: Address,
    proto: Option<Ipv4Protocol>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    icmp: Option<u8>,
}
pub fn extended(id: u16) -> Result<bool, &'static str> {
    match id {
        1..=99 | 1300..=1999 => Ok(false),
        100..=199 | 2000..=2699 => Ok(true),
        _ => Err("Expected IPv4 ACL 1-199 or 1300-2699"),
    }
}
impl Rule {
    /// Parse the operands of a numbered IPv4 entry. The full input must match.
    pub fn parse(id: u16, permit: bool, tail: &str) -> Result<Self, &'static str> {
        let ext = extended(id)?;
        let text = tail.to_ascii_lowercase();
        let mut words = text.split_whitespace().peekable();
        type Words<'a> = std::iter::Peekable<std::str::SplitWhitespace<'a>>;
        fn address(w: &mut Words<'_>, standard: bool) -> Result<Address, &'static str> {
            let first = w
                .next()
                .ok_or("Expected any, host or address and wildcard")?;
            if first == "any" {
                return Ok(Address::ANY);
            }
            let ip = if first == "host" {
                w.next().ok_or("Expected IPv4 host")?
            } else {
                first
            }
            .parse()
            .map_err(|_| "Invalid IPv4 address")?;
            let wild = if first == "host" || (standard && w.peek().is_none()) {
                Ipv4Addr::UNSPECIFIED
            } else {
                w.next()
                    .ok_or("Expected wildcard mask")?
                    .parse()
                    .map_err(|_| "Invalid wildcard mask")?
            };
            Ok(Address { ip, wild })
        }
        fn port(
            w: &mut Words<'_>,
            proto: Option<Ipv4Protocol>,
        ) -> Result<Option<u16>, &'static str> {
            if w.peek() != Some(&"eq") {
                return Ok(None);
            }
            w.next();
            let p = match (proto, w.next().ok_or("Missing port after eq")?) {
                (Some(Ipv4Protocol::Udp | Ipv4Protocol::Tcp), "domain") => 53,
                (Some(Ipv4Protocol::Tcp), "www") => 80,
                (Some(Ipv4Protocol::Tcp), "https") => 443,
                (Some(Ipv4Protocol::Udp), "bootps") => 67,
                (Some(Ipv4Protocol::Udp), "bootpc") => 68,
                (_, n) => n
                    .parse()
                    .map_err(|_| "Expected numeric port or supported service name")?,
            };
            Ok(Some(p))
        }
        let proto = if ext {
            match words.next() {
                Some("ip") => None,
                Some("ospf") => Some(Ipv4Protocol::Other(89)),
                Some("icmp") => Some(Ipv4Protocol::Icmp),
                Some("tcp") => Some(Ipv4Protocol::Tcp),
                Some("udp") => Some(Ipv4Protocol::Udp),
                _ => return Err("Expected ip, ospf, icmp, tcp or udp"),
            }
        } else {
            None
        };
        let transport = matches!(proto, Some(Ipv4Protocol::Tcp | Ipv4Protocol::Udp));
        let src = address(&mut words, !ext)?;
        let src_port = if transport {
            port(&mut words, proto)?
        } else {
            None
        };
        let dst = if ext {
            address(&mut words, false)?
        } else {
            Address::ANY
        };
        let dst_port = if transport {
            port(&mut words, proto)?
        } else {
            None
        };
        let icmp = if proto == Some(Ipv4Protocol::Icmp) {
            match words.next() {
                Some("echo") => Some(8),
                Some("echo-reply") => Some(0),
                None => None,
                _ => return Err("Expected echo or echo-reply"),
            }
        } else {
            None
        };
        if words.next().is_some() {
            return Err("Unsupported access-list qualifier");
        }
        Ok(Self {
            permit,
            src,
            dst,
            proto,
            src_port,
            dst_port,
            icmp,
        })
    }
    pub fn description(&self, ext: bool) -> String {
        let action = if self.permit { "permit" } else { "deny" };
        if !ext {
            return format!("{action} {}", self.src);
        }
        let proto = match self.proto {
            None => "ip",
            Some(Ipv4Protocol::Other(89)) => "ospf",
            Some(Ipv4Protocol::Udp) => "udp",
            Some(Ipv4Protocol::Tcp) => "tcp",
            _ => "icmp",
        };
        let eq = |p: Option<u16>| p.map_or_else(String::new, |v| format!(" eq {v}"));
        let icmp = match self.icmp {
            Some(8) => " echo",
            Some(0) => " echo-reply",
            _ => "",
        };
        format!(
            "{action} {proto} {}{} {}{}{icmp}",
            self.src,
            eq(self.src_port),
            self.dst,
            eq(self.dst_port)
        )
    }
    pub(crate) fn matches(&self, p: &Ipv4Packet) -> bool {
        if !self.src.matches(p.src)
            || !self.dst.matches(p.dst)
            || self.proto.is_some_and(|v| v != p.protocol)
        {
            return false;
        }
        if let Some(t) = self.icmp {
            return p.fragment_offset == 0 && p.payload.first() == Some(&t);
        }
        if self.src_port.is_some() || self.dst_port.is_some() {
            if p.fragment_offset != 0 || p.payload.len() < 4 {
                return false;
            }
            return self
                .src_port
                .is_none_or(|v| v == u16::from_be_bytes([p.payload[0], p.payload[1]]))
                && self
                    .dst_port
                    .is_none_or(|v| v == u16::from_be_bytes([p.payload[2], p.payload[3]]));
        }
        true
    }
}
#[derive(Clone, Debug, Default)]
pub struct List {
    pub entries: Vec<(Rule, u64)>,
    pub implicit: u64,
}
#[derive(Clone, Debug, Default)]
pub struct Filters {
    /// Optional observer for an assessment probe, installed only on a grading fork.
    pub probe: Option<DenyProbe>,
    pub lists: BTreeMap<u16, List>,
    pub bindings: BTreeMap<(u16, Direction), u16>,
}
#[derive(Clone, Debug)]
pub struct DenyProbe {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub session: u16,
    pub list: u16,
    pub hits: u32,
}
impl Filters {
    pub fn allow(
        &mut self,
        ctx: &mut NetCtx,
        port: u16,
        direction: Direction,
        p: &Ipv4Packet,
    ) -> bool {
        let Some(id) = self.bindings.get(&(port, direction)) else {
            return true;
        };
        let Some(list) = self.lists.get_mut(id) else {
            return true;
        };
        let mut matched = None;
        for (i, (rule, hits)) in list.entries.iter_mut().enumerate() {
            if rule.matches(p) {
                *hits = hits.saturating_add(1);
                if rule.permit {
                    return true;
                }
                if let Some(probe) = &mut self.probe
                    && probe.list == *id
                    && p.src == probe.src
                    && p.dst == probe.dst
                    && p.protocol == Ipv4Protocol::Icmp
                    && p.fragment_offset == 0
                    && p.payload.len() >= 8
                    && p.payload[0] == 8
                    && p.payload[4..6] == probe.session.to_be_bytes()
                {
                    probe.hits = probe.hits.saturating_add(1);
                }
                matched = Some((i + 1) * 10);
                break;
            }
        }
        if matched.is_none() {
            list.implicit = list.implicit.saturating_add(1);
        }
        ctx.log(
            LogKind::FrameDrop,
            Some(port),
            format!(
                "ACL {id} {} {} deny {}",
                direction.name(),
                matched.map_or_else(|| "implicit".into(), |seq| seq.to_string()),
                p.summary()
            ),
        );
        false
    }
}
