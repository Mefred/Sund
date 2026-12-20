//! IPv4 egress MTU, path discovery and bounded destination reassembly.
use crate::{IpStack, ip_stack::SendError};
use std::{
    collections::{BTreeMap, VecDeque},
    net::Ipv4Addr as Ip,
    time::Duration,
};
use sund_packet::{ethernet::DEFAULT_MTU, icmp::Icmpv4, ipv4::Ipv4Packet as Packet};
use sund_sim::{LogKind, NetCtx, device::DeviceTimerId};
type Key = (Ip, Ip, u8, u16);
pub(crate) const EXPIRY: u16 = 23;

#[derive(Clone, Debug, Default)]
pub(crate) struct Datagrams {
    pub mtu: BTreeMap<u16, usize>,
    parts: BTreeMap<Key, Assembly>,
    cache: BTreeMap<Ip, (usize, Duration)>,
    sent: VecDeque<(Duration, Vec<u8>)>,
}
#[derive(Clone, Debug)]
struct Assembly {
    deadline: Duration,
    first: Option<Packet>,
    pieces: BTreeMap<usize, Vec<u8>>,
    size: Option<usize>,
    bytes: usize,
}
impl Assembly {
    fn insert(&mut self, mut p: Packet) -> Result<bool, ()> {
        let start = usize::from(p.fragment_offset) * 8;
        let end = start + p.payload.len();
        if end > 65515
            || p.dont_fragment
            || !p.options.is_empty()
            || p.payload.is_empty()
            || (p.more_fragments && !p.payload.len().is_multiple_of(8))
            || self.pieces.len() >= 2048
        {
            return Err(());
        }
        if self.size.is_some_and(|s| {
            end > s || (!p.more_fragments && end != s) || (p.more_fragments && end == s)
        }) {
            return Err(());
        }
        if let Some((&a, b)) = self.pieces.range(..end).next_back() {
            if a == start && *b == p.payload && p.more_fragments == (self.size != Some(end)) {
                return Ok(false);
            }
            if a + b.len() > start {
                return Err(());
            }
        }
        if !p.more_fragments {
            if self.pieces.range(end..).next().is_some() {
                return Err(());
            }
            self.size = Some(end);
        }
        self.bytes += p.payload.len();
        self.pieces.insert(start, std::mem::take(&mut p.payload));
        if start == 0 {
            self.first = Some(p);
        }
        Ok(self.size == Some(self.bytes))
    }
}
impl IpStack {
    pub fn set_mtu(&mut self, i: u16, mtu: usize) -> Result<(), &'static str> {
        if self.interface(i).is_none() || !(68..=DEFAULT_MTU).contains(&mtu) {
            return Err("expected interface MTU 68-1500");
        }
        let d = self.datagrams.get_or_insert_with(Default::default);
        if mtu == DEFAULT_MTU {
            d.mtu.remove(&i);
        } else {
            d.mtu.insert(i, mtu);
        }
        d.cache.clear();
        Ok(())
    }
    pub fn mtu(&self, i: u16) -> usize {
        self.datagrams
            .as_ref()
            .and_then(|d| d.mtu.get(&i))
            .copied()
            .unwrap_or(DEFAULT_MTU)
    }
    pub fn path_mtu(&self, dst: Ip, now: Duration) -> Option<usize> {
        let link = self.mtu(self.lookup_route(dst)?.out_iface);
        Some(
            self.datagrams
                .as_ref()
                .and_then(|d| d.cache.get(&dst))
                .filter(|(_, until)| *until > now)
                .map_or(link, |(m, _)| link.min(*m)),
        )
    }
    pub(crate) fn learn_mtu(&mut self, c: &mut NetCtx, error: &Icmpv4) {
        let Some(d) = &mut self.datagrams else { return };
        let q = &error.payload;
        let now = c.now().as_duration();
        if q.len() < 28
            || q[0] != 0x45
            || !d.sent.iter().any(|(until, h)| {
                *until > now && q[..8] == h[..8] && q[9] == h[9] && q[12..28] == h[12..28]
            })
        {
            return;
        }
        let dst = Ip::new(q[16], q[17], q[18], q[19]);
        let mtu = u16::from_be_bytes([error.rest[2], error.rest[3]]) as usize;
        if mtu < 68 || mtu >= u16::from_be_bytes([q[2], q[3]]) as usize {
            return;
        }
        d.cache.retain(|_, (_, until)| *until > now);
        if d.cache.len() < 256 || d.cache.contains_key(&dst) {
            let entry = d
                .cache
                .entry(dst)
                .or_insert((mtu, now + Duration::from_secs(600)));
            entry.0 = entry.0.min(mtu);
            let learned = entry.0;
            c.log(LogKind::Info, None, format!("PMTU {dst} {learned}"));
            if q[9] == 6 {
                self.tcp_mtu(c, dst, learned);
            }
        }
    }
    pub(crate) fn transmit_packet(
        &mut self,
        c: &mut NetCtx,
        i: u16,
        via: Ip,
        p: Packet,
        local: bool,
    ) -> Result<(), SendError> {
        let mtu = if local {
            self.path_mtu(p.dst, c.now().as_duration())
                .unwrap_or(self.mtu(i))
        } else {
            self.mtu(i)
        };
        if p.total_len() > 65535 {
            return Err(SendError::TooLarge);
        }
        if p.total_len() <= mtu {
            let bytes = p.encode();
            if local && p.dont_fragment && bytes.len() >= 68 {
                let d = self.datagrams.get_or_insert_with(Default::default);
                if d.sent.len() >= 128 {
                    d.sent.pop_front();
                }
                d.sent.push_back((
                    c.now().as_duration() + Duration::from_secs(60),
                    bytes[..28].to_vec(),
                ));
            }
            return self.send_via_arp(c, i, via, bytes);
        }
        if p.dont_fragment
            || !p.options.is_empty()
            || usize::from(p.fragment_offset) * 8 + p.payload.len() > 65515
        {
            return Err(SendError::TooLarge);
        }
        let chunk = (mtu - 20) / 8 * 8;
        let mut f = p;
        let base = f.fragment_offset;
        let more = f.more_fragments;
        let payload = std::mem::take(&mut f.payload);
        for (idx, part) in payload.chunks(chunk).enumerate() {
            f.fragment_offset = base + (idx * chunk / 8) as u16;
            f.more_fragments = more || (idx + 1) * chunk < payload.len();
            f.payload.clear();
            f.payload.extend_from_slice(part);
            self.send_via_arp(c, i, via, f.encode())?;
        }
        Ok(())
    }
    pub(crate) fn reassemble(&mut self, c: &mut NetCtx, p: Packet) -> Option<Packet> {
        let d = self.datagrams.get_or_insert_with(Default::default);
        let key = (p.src, p.dst, p.protocol.to_u8(), p.identification);
        if d.parts.len() >= 32 && !d.parts.contains_key(&key) {
            c.log(LogKind::FrameDrop, None, "IPv4 reassembly limit");
            return None;
        }
        let a = d.parts.entry(key).or_insert_with(|| {
            let timeout = Duration::from_secs(30);
            c.schedule_timer(timeout, DeviceTimerId::new(EXPIRY, 0));
            Assembly {
                deadline: c.now().as_duration() + timeout,
                first: None,
                pieces: BTreeMap::new(),
                size: None,
                bytes: 0,
            }
        });
        match a.insert(p) {
            Ok(false) => return None,
            Err(()) => {
                d.parts.remove(&key);
                c.log(
                    LogKind::FrameDrop,
                    None,
                    "invalid or overlapping IPv4 fragments",
                );
                return None;
            }
            _ => {}
        }
        let mut result = a.first.take()?;
        result.more_fragments = false;
        result.payload.reserve(a.bytes);
        for data in a.pieces.values() {
            result.payload.extend_from_slice(data);
        }
        d.parts.remove(&key);
        Some(result)
    }
    pub(crate) fn expire_fragments(&mut self, c: &mut NetCtx) {
        if let Some(d) = &mut self.datagrams {
            d.parts.retain(|_, a| {
                if a.deadline > c.now().as_duration() {
                    return true;
                }
                c.log(LogKind::FrameDrop, None, "IPv4 reassembly timeout");
                false
            });
        }
    }
}
