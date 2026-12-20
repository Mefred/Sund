//! Explicit probes for extended ping, TTL tracing and IPv4 address conflict tests.
use crate::IpStack;
use std::{net::Ipv4Addr as Ip, time::Duration};
use sund_packet::{
    EtherType, Frame,
    arp::ArpPacket,
    icmp::Icmpv4,
    ipv4::{Ipv4Packet, Ipv4Protocol},
    mac::BROADCAST,
};
use sund_sim::{LogKind, NetCtx};
#[derive(Clone, Copy, Debug)]
pub struct Probe {
    pub src: Option<Ip>,
    pub dst: Ip,
    pub ttl: u8,
    pub size: u16,
    pub df: bool,
}
#[derive(Clone, Copy, Debug)]
pub struct Response {
    pub from: Ip,
    pub kind: u8,
    pub code: u8,
    pub elapsed: Duration,
}
#[derive(Clone, Debug, Default)]
pub(crate) struct Diagnostics {
    seq: u16,
    waiting: Option<(Ip, Ip, Duration)>,
    response: Option<Response>,
    conflicts: std::collections::BTreeMap<u16, Ip>,
    testing: std::collections::BTreeMap<u16, Ip>,
}
impl IpStack {
    pub fn probe(&mut self, c: &mut NetCtx, opts: Probe) -> Result<(), &'static str> {
        let src = opts
            .src
            .or_else(|| {
                self.lookup_route(opts.dst)
                    .and_then(|r| self.interface(r.out_iface)?.ip)
            })
            .ok_or("No route")?;
        if !self.owns_ip(src)
            || opts.ttl == 0
            || !(28..=65535).contains(&opts.size)
            || opts.dst.is_multicast()
            || opts.dst.is_broadcast()
            || opts.dst.is_unspecified()
        {
            return Err("Invalid probe parameters");
        }
        let state = self.diagnostics.get_or_insert_with(Default::default);
        state.seq = state.seq.wrapping_add(1);
        state.waiting = Some((src, opts.dst, c.now().as_duration()));
        state.response = None;
        let msg = Icmpv4::echo_request(0, state.seq, vec![0x73; opts.size as usize - 28]);
        let mut p = Ipv4Packet::new(src, opts.dst, Ipv4Protocol::Icmp, msg.encode());
        p.ttl = opts.ttl;
        p.dont_fragment = opts.df;
        self.send_packet(c, p).map_err(|e| match e {
            crate::ip_stack::SendError::TooLarge => "Packet exceeds path MTU",
            _ => "Probe transmission failed",
        })
    }
    pub fn probe_result(&self) -> Option<Response> {
        self.diagnostics.as_ref()?.response
    }
    pub(crate) fn observe_icmp(&mut self, c: &NetCtx, from: Ip, dst: Ip, m: &Icmpv4) {
        let Some(d) = &mut self.diagnostics else {
            return;
        };
        let Some((local, target, start)) = d.waiting else {
            return;
        };
        if dst != local {
            return;
        }
        let q = &m.payload;
        let matched = match m.msg_type {
            0 => from == target && m.code == 0 && m.echo_id() == 0 && m.echo_seq() == d.seq,
            3 | 11 => {
                q.len() >= 28
                    && q[0] == 0x45
                    && q[9] == 1
                    && q[12..16] == local.octets()
                    && q[16..20] == target.octets()
                    && q[20] == 8
                    && q[24..26] == [0, 0]
                    && q[26..28] == d.seq.to_be_bytes()
            }
            _ => false,
        };
        if matched {
            d.waiting = None;
            d.response = Some(Response {
                from,
                kind: m.msg_type,
                code: m.code,
                elapsed: c.now().as_duration().saturating_sub(start),
            });
        }
    }
    pub fn gratuitous_arp(&mut self, c: &mut NetCtx, port: u16) -> Result<(), &'static str> {
        let ip = self
            .interface(port)
            .and_then(|p| p.ip)
            .ok_or("No IPv4 address")?;
        self.arp_probe(c, port, ip, ip)
    }
    fn arp_probe(
        &mut self,
        c: &mut NetCtx,
        port: u16,
        src: Ip,
        target: Ip,
    ) -> Result<(), &'static str> {
        if !self.operational(port) {
            return Err("Interface down");
        }
        let mac = self.interface(port).unwrap().mac;
        let p = ArpPacket::request(mac, src, target);
        self.emit(
            c,
            port,
            Frame::new(BROADCAST, mac, EtherType::Arp, p.encode()),
        );
        Ok(())
    }
    pub fn test_address(&mut self, c: &mut NetCtx, port: u16, ip: Ip) -> Result<(), &'static str> {
        if ip.is_multicast() || ip.is_unspecified() || ip.is_broadcast() {
            return Err("Expected unicast address");
        }
        self.arp_probe(c, port, Ip::UNSPECIFIED, ip)?;
        let d = self.diagnostics.get_or_insert_with(Default::default);
        d.testing.insert(port, ip);
        d.conflicts.remove(&port);
        Ok(())
    }
    pub fn finish_address_test(&mut self, port: u16) -> Option<bool> {
        let d = self.diagnostics.as_mut()?;
        let target = d.testing.remove(&port)?;
        Some(d.conflicts.get(&port) != Some(&target))
    }
    pub(crate) fn observe_arp(&mut self, c: &mut NetCtx, i: u16, p: &ArpPacket) -> bool {
        let Some(iface) = self.interface(i) else {
            return false;
        };
        if p.sender_mac == iface.mac {
            return true;
        }
        let own = !p.sender_ip.is_unspecified() && iface.ip == Some(p.sender_ip);
        let candidate = if p.sender_ip.is_unspecified() {
            p.target_ip
        } else {
            p.sender_ip
        };
        if own
            || self
                .diagnostics
                .as_ref()
                .is_some_and(|d| d.testing.get(&i) == Some(&candidate))
        {
            self.diagnostics
                .get_or_insert_with(Default::default)
                .conflicts
                .insert(i, candidate);
            c.log(
                LogKind::Info,
                Some(i),
                format!(
                    "Duplicate IPv4 address {candidate} claimed by {}",
                    p.sender_mac
                ),
            );
        }
        own
    }
}
