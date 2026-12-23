//! First-hop ingress policies. Keys always include the classified VLAN.
use crate::snooping::Snooping;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
use sund_packet::{EtherType, Frame, arp::ArpPacket, ipv4::Ipv4Packet, ipv6::Packet};
#[derive(Default, Clone, Debug)]
pub struct Inspection {
    pub dai: BTreeSet<u16>,
    pub arp_trust: BTreeSet<u16>,
    pub source: BTreeSet<u16>,
    pub ra: BTreeSet<u16>,
    pub rate: BTreeMap<u16, u16>,
    pub option82: bool,
    pub counters: BTreeMap<&'static str, u64>,
    windows: BTreeMap<u16, (u64, u16)>,
}
impl Inspection {
    pub fn rate_limit(&mut self, i: u16, now: Duration) -> Result<(), &'static str> {
        if let Some(&limit) = self.rate.get(&i) {
            let w = self.windows.entry(i).or_default();
            if w.0 != now.as_secs() {
                *w = (now.as_secs(), 0)
            }
            if w.1 >= limit {
                return Err("DHCP rate limit");
            }
            w.1 += 1;
        }
        Ok(())
    }
    pub fn port_config(&self, i: u16) -> Vec<String> {
        let mut v = vec![];
        if self.arp_trust.contains(&i) {
            v.push(" ip arp inspection trust".into())
        }
        if self.source.contains(&i) {
            v.push(" ip verify source".into())
        }
        if self.ra.contains(&i) {
            v.push(" ipv6 nd raguard".into())
        }
        if let Some(n) = self.rate.get(&i) {
            v.push(format!(" ip dhcp snooping limit rate {n}"))
        }
        v
    }
    pub fn forget(&mut self, i: u16) {
        self.windows.remove(&i);
    }
}
impl Snooping {
    pub fn forget(&mut self, i: u16) {
        self.pending.retain(|_, b| b.1 != i);
        self.bindings.retain(|_, b| b.1 != i);
        self.guard.forget(i);
    }
    pub fn validate_source(
        &self,
        f: &Frame,
        i: u16,
        v: u16,
        now: Duration,
    ) -> Result<(), &'static str> {
        let bound = |ip| {
            self.bindings
                .get(&(v, f.src.0))
                .is_some_and(|&(addr, port, end)| port == i && addr == ip && end > now)
        };
        match f.ethertype {
            EtherType::Arp if self.guard.dai.contains(&v) && !self.guard.arp_trust.contains(&i) => {
                let a = ArpPacket::decode(&f.payload).map_err(|_| "DAI malformed ARP")?;
                if a.sender_mac != f.src
                    || !matches!(a.operation, 1 | 2)
                    || !(bound(a.sender_ip) || a.operation == 1 && a.sender_ip.is_unspecified())
                {
                    return Err("DAI invalid sender");
                }
            }
            EtherType::Ipv4 if self.guard.source.contains(&i) => {
                let ip = Ipv4Packet::decode(&f.payload)
                    .map_err(|_| "IP Source Guard malformed packet")?;
                // The DHCP exemption is checked again by the snooping parser.
                if !bound(ip.src)
                    && !(self.enabled
                        && self.vlans.contains(&v)
                        && !self.trusted.contains(&i)
                        && ip.fragment_offset == 0
                        && f.payload[9] == 17
                        && ip.payload.starts_with(&[0, 68, 0, 67]))
                {
                    return Err("IP Source Guard unbound source");
                }
            }
            EtherType::Ipv6 if self.guard.ra.contains(&i) => {
                let ip = Packet::decode(&f.payload).map_err(|_| "RA Guard malformed IPv6")?;
                let (mut next, mut bytes) = (ip.next, ip.data.as_slice());
                // Walk only bounded, complete extension headers. Do not trust a
                // fragment chain to identify an ICMPv6 control message.
                for _ in 0..16 {
                    match next {
                        0 | 43 | 60 | 51 if bytes.len() >= 2 => {
                            let n = if next == 51 {
                                (bytes[1] as usize + 2) * 4
                            } else {
                                (bytes[1] as usize + 1) * 8
                            };
                            next = bytes[0];
                            bytes = bytes.get(n..).ok_or("RA Guard truncated extension")?;
                        }
                        0 | 43 | 60 | 51 | 44 => return Err("RA Guard unverifiable extension"),
                        58 if bytes.first() == Some(&134) => {
                            return Err("RA Guard router advertisement");
                        }
                        _ => return Ok(()),
                    }
                }
                return Err("RA Guard extension limit");
            }
            _ => {}
        }
        Ok(())
    }
}

/// Physical ingress policing in fixed virtual second buckets.
#[derive(Clone, Debug, Default)]
pub struct Storm {
    pub limit: [u32; 3],
    pub shutdown: bool,
    pub disabled: bool,
    pub dropped: [u64; 3],
    count: [u32; 3],
    second: u64,
}
impl Storm {
    pub const CLASSES: [&'static str; 3] = ["broadcast", "multicast", "unicast"];
    pub fn admit(&mut self, frame: &Frame, known: bool, now: Duration) -> bool {
        let class = if frame.dst.is_broadcast() {
            0
        } else if frame.dst.is_multicast() {
            1
        } else if !known {
            2
        } else {
            return true;
        };
        let max = self.limit[class];
        if max == 0 {
            return true;
        }
        if self.second != now.as_secs() {
            self.reset();
            self.second = now.as_secs();
        }
        if self.count[class] >= max {
            self.dropped[class] += 1;
            self.disabled = self.shutdown;
            return false;
        }
        self.count[class] += 1;
        true
    }
    pub fn reset(&mut self) {
        self.count = [0; 3];
        self.disabled = false;
    }
    pub fn config(&self, lines: &mut Vec<String>) {
        for (name, n) in Self::CLASSES.iter().zip(self.limit) {
            if n > 0 {
                lines.push(format!(" storm-control {name} level pps {n}"))
            }
        }
        if self.shutdown {
            lines.push(" storm-control action shutdown".into())
        }
    }
}
