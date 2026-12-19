//! Traditional IPv4 NAT. Dynamic entries are endpoint-dependent and
//! indexed in both directions. Idle timers use the network's virtual clock.
use crate::{IpStack, acl::Filters};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr as Ip,
    time::Duration,
};
use sund_packet::{
    ipv4::{Ipv4Packet as Packet, Ipv4Protocol},
    nat::{self, Side},
};
use sund_sim::{LogKind, NetCtx};

pub(crate) const TIMER: u16 = 21;
const BASE: u16 = 40000;
const LIMIT: u16 = 8192;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Inside,
    Outside,
}
impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Inside => "inside",
            Self::Outside => "outside",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Flow {
    pub protocol: u8,
    pub local: Ip,
    pub port: u16,
    pub peer: Ip,
    pub remote: u16,
}
#[derive(Clone, Debug)]
pub struct Binding {
    pub flow: Flow,
    pub global: Ip,
    pub expires: Duration,
}
#[derive(Clone, Debug, Default)]
pub struct Nat {
    pub roles: BTreeMap<u16, Role>,
    pub overload: Option<(u16, u16)>,
    pub statics: BTreeMap<Ip, Ip>,
    aliases: BTreeMap<Ip, Ip>,
    reverse: BTreeMap<u16, Binding>,
    forward: BTreeMap<Flow, u16>,
    expiry: BTreeSet<(Duration, u16)>,
    cursor: u16,
    scheduled: Option<Duration>,
    pub hits: u64,
    pub expired: u64,
}
impl Nat {
    fn schedule(&mut self, c: &mut NetCtx) {
        let Some(&(due, _)) = self.expiry.first() else {
            return;
        };
        if self.scheduled.is_some_and(|t| t <= due) {
            return;
        }
        self.scheduled = Some(due);
        c.schedule_timer(
            due.saturating_sub(c.now().as_duration()),
            sund_sim::device::DeviceTimerId::new(TIMER, 0),
        );
    }
    pub(crate) fn tick(&mut self, c: &mut NetCtx) {
        let now = c.now().as_duration();
        if self.scheduled != Some(now) {
            return;
        }
        self.scheduled = None;
        self.expire(now);
        self.schedule(c);
    }
    pub fn clear(&mut self) {
        self.reverse.clear();
        self.forward.clear();
        self.expiry.clear();
    }
    pub fn set_static(&mut self, local: Ip, global: Ip, remove: bool) -> Result<(), &'static str> {
        if remove {
            if self.statics.get(&local) != Some(&global) {
                return Err("No such static translation");
            }
            self.statics.remove(&local);
            self.aliases.remove(&global);
        } else {
            if self.statics.get(&local) == Some(&global) {
                return Ok(());
            }
            if self.statics.contains_key(&local)
                || self.aliases.contains_key(&global)
                || self.aliases.contains_key(&local)
                || self.statics.contains_key(&global)
            {
                return Err("Conflicting static translation");
            }
            self.statics.insert(local, global);
            self.aliases.insert(global, local);
            // Static precedence invalidates only this host's overload sessions.
            self.reverse.retain(|key, binding| {
                if binding.flow.local != local {
                    return true;
                }
                self.forward.remove(&binding.flow);
                self.expiry.remove(&(binding.expires, *key));
                false
            });
        }
        Ok(())
    }
    pub fn entries(&self, now: Duration) -> impl Iterator<Item = (u16, &Binding)> {
        self.reverse
            .iter()
            .filter(move |(_, b)| b.expires > now)
            .map(|(&i, b)| (i, b))
    }
    pub fn expire(&mut self, now: Duration) {
        while let Some(&(due, key)) = self.expiry.first() {
            if due > now {
                break;
            }
            self.expiry.pop_first();
            let entry = self.reverse.remove(&key).unwrap();
            self.forward.remove(&entry.flow);
            self.expired += 1;
        }
    }
    fn refresh(&mut self, key: u16, now: Duration) {
        let b = self.reverse.get_mut(&key).unwrap();
        self.expiry.remove(&(b.expires, key));
        b.expires = now.saturating_add(Duration::from_secs(match b.flow.protocol {
            1 => 60,
            17 => 120,
            _ => 300,
        }));
        self.expiry.insert((b.expires, key));
    }
    fn allocate(&mut self, flow: Flow, global: Ip) -> Result<u16, &'static str> {
        if let Some(&key) = self.forward.get(&flow) {
            return Ok(key);
        }
        for _ in 0..LIMIT {
            let key = BASE + self.cursor;
            self.cursor = (self.cursor + 1) % LIMIT;
            if let std::collections::btree_map::Entry::Vacant(slot) = self.reverse.entry(key) {
                slot.insert(Binding {
                    flow,
                    global,
                    expires: Duration::ZERO,
                });
                self.forward.insert(flow, key);
                return Ok(key);
            }
        }
        Err("PAT table exhausted")
    }
    fn outbound(
        &mut self,
        p: &mut Packet,
        out: u16,
        global: Ip,
        filters: Option<&mut Filters>,
        now: Duration,
    ) -> Result<bool, &'static str> {
        if let Some(&alias) = self.statics.get(&p.src) {
            nat::rewrite(p, Side::Source, alias, None)?;
            return Ok(true);
        }
        let Some((list, iface)) = self.overload else {
            return Ok(false);
        };
        if iface != out {
            return Ok(false);
        }
        let Some(acl) = filters.and_then(|f| f.lists.get_mut(&list)) else {
            return Ok(false);
        };
        let Some((rule, hits)) = acl.entries.iter_mut().find(|(r, _)| r.matches(p)) else {
            acl.implicit = acl.implicit.saturating_add(1);
            return Ok(false);
        };
        *hits = hits.saturating_add(1);
        if !rule.permit {
            return Ok(false);
        }
        let (port, remote) = nat::endpoints(p, Side::Source)?;
        if p.protocol == Ipv4Protocol::Icmp && p.payload[0] != 8 {
            return Err("PAT requires an outbound echo request");
        }
        self.expire(now);
        let flow = Flow {
            protocol: p.protocol.to_u8(),
            local: p.src,
            port,
            peer: p.dst,
            remote,
        };
        let key = self.allocate(flow, global)?;
        self.reverse.get_mut(&key).unwrap().global = global;
        self.refresh(key, now);
        nat::rewrite(p, Side::Source, global, Some(key))?;
        Ok(true)
    }
    fn inbound(
        &mut self,
        p: &mut Packet,
        i: u16,
        own: Option<Ip>,
        now: Duration,
    ) -> Result<bool, &'static str> {
        if let Some(&local) = self.aliases.get(&p.dst) {
            nat::rewrite(p, Side::Destination, local, None)?;
            return Ok(true);
        }
        if self.overload.map(|(_, port)| port) != Some(i) || own != Some(p.dst) {
            return Ok(false);
        }
        if !matches!(
            p.protocol,
            Ipv4Protocol::Udp | Ipv4Protocol::Tcp | Ipv4Protocol::Icmp
        ) || (p.protocol == Ipv4Protocol::Icmp && p.payload.first() != Some(&0))
        {
            return Ok(false);
        }
        let (key, remote) = nat::endpoints(p, Side::Destination)?;
        self.expire(now);
        let Some(b) = self.reverse.get(&key) else {
            return Ok(false);
        };
        let f = b.flow;
        if b.global != p.dst
            || f.protocol != p.protocol.to_u8()
            || f.peer != p.src
            || f.remote != remote
        {
            return Ok(false);
        }
        nat::rewrite(p, Side::Destination, f.local, Some(f.port))?;
        self.refresh(key, now);
        Ok(true)
    }
}
impl IpStack {
    pub(crate) fn nat_alias(&self, i: u16, ip: Ip) -> bool {
        self.nat
            .as_ref()
            .is_some_and(|n| n.roles.get(&i) == Some(&Role::Outside) && n.aliases.contains_key(&ip))
            && self.interface(i).is_some_and(|p| p.on_subnet(ip))
    }
    pub(crate) fn translate(
        &mut self,
        c: &mut NetCtx,
        input: u16,
        out: Option<u16>,
        p: &mut Packet,
    ) -> bool {
        let port = out.unwrap_or(input);
        let own = self.interface(port).and_then(|p| p.ip);
        let Some(n) = self.nat.as_mut() else {
            return true;
        };
        if n.roles.get(&port) != Some(&Role::Outside)
            || p.dst.is_multicast()
            || p.dst.is_broadcast()
        {
            return true;
        }
        let now = c.now().as_duration();
        let (src, dst) = (p.src, p.dst);
        let result = if out.is_some() {
            if n.roles.get(&input) != Some(&Role::Inside) {
                return true;
            }
            let Some(global) = own else { return true };
            n.outbound(p, port, global, self.filters.as_deref_mut(), now)
        } else {
            n.inbound(p, port, own, now)
        };
        n.schedule(c);
        match result {
            Err(reason) => {
                c.log(LogKind::FrameDrop, Some(port), format!("NAT {reason}"));
                false
            }
            Ok(false) => true,
            Ok(true) => {
                if out.is_none()
                    && !self.lookup_route(p.dst).is_some_and(|r| {
                        self.nat.as_ref().unwrap().roles.get(&r.out_iface) == Some(&Role::Inside)
                    })
                {
                    c.log(LogKind::FrameDrop, Some(port), "NAT no inside route");
                    return false;
                }
                self.nat.as_mut().unwrap().hits += 1;
                c.log(
                    LogKind::Info,
                    Some(port),
                    format!(
                        "NAT {} {src} -> {dst} translated {} -> {}",
                        p.protocol, p.src, p.dst
                    ),
                );
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::Rule;
    use sund_packet::udp::UdpDatagram;
    fn udp(src: Ip, dst: Ip, from: u16, to: u16) -> Packet {
        Packet::new(
            src,
            dst,
            Ipv4Protocol::Udp,
            UdpDatagram::new(from, to, vec![0, 1, 2])
                .with_checksum(src.into(), dst.into())
                .encode(),
        )
    }
    #[test]
    fn colliding_clients_peer_validation_and_expiry() {
        let mut config = Nat {
            overload: Some((1, 1)),
            ..Default::default()
        };
        let mut acl = Filters::default();
        acl.lists
            .entry(1)
            .or_default()
            .entries
            .push((Rule::parse(1, true, "10.0.0.0 0.0.0.255").unwrap(), 0));
        let global = Ip::new(192, 0, 2, 1);
        let peer = Ip::new(192, 0, 2, 2);
        let mut keys = BTreeSet::new();
        for host in 1..=2 {
            let local = Ip::new(10, 0, 0, host);
            let mut p = udp(local, peer, 51234, 53);
            assert!(
                config
                    .outbound(&mut p, 1, global, Some(&mut acl), Duration::ZERO)
                    .unwrap()
            );
            assert_eq!(p.src, global);
            let (key, _) = nat::endpoints(&p, Side::Source).unwrap();
            assert!(keys.insert(key));
            let mut wrong = udp(peer, global, 54, key);
            assert!(
                !config
                    .inbound(&mut wrong, 1, Some(global), Duration::ZERO)
                    .unwrap()
            );
            let mut answer = udp(peer, global, 53, key);
            assert!(
                config
                    .inbound(&mut answer, 1, Some(global), Duration::from_secs(10))
                    .unwrap()
            );
            assert_eq!(answer.dst, local);
            assert_eq!(nat::endpoints(&answer, Side::Destination), Ok((51234, 53)));
        }
        config.expire(Duration::from_secs(120));
        assert_eq!(config.forward.len(), 2);
        config.expire(Duration::from_secs(130));
        assert_eq!(config.expired, 2);
        for key in keys {
            assert!(
                !config
                    .inbound(
                        &mut udp(peer, global, 53, key),
                        1,
                        Some(global),
                        Duration::from_secs(131)
                    )
                    .unwrap()
            );
        }
        assert!(config.forward.is_empty() && config.expiry.is_empty());
    }
}
