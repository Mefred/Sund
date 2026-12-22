//! IPv6 forwarding, static routes, ICMPv6 and Ethernet neighbor resolution.
pub mod dhcp;
mod fragments;
mod redirect;
pub use fragments::EXPIRE_PARTS;
mod routers;
mod slaac;
pub use slaac::INVALIDATE;
mod udp;
use crate::IpStack;
use std::net::SocketAddrV6;
/// Zone zero is reserved for unscoped addresses.
pub fn endpoint_on(i: u16, ip: Ip, port: u16) -> SocketAddrV6 {
    SocketAddrV6::new(
        ip,
        port,
        0,
        if ip.is_unicast_link_local() {
            u32::from(i) + 1
        } else {
            0
        },
    )
}
use std::{collections::BTreeMap, net::Ipv6Addr as Ip, time::Duration};
use sund_packet::{
    EtherType, Frame, MacAddr,
    ipv6::{Packet, solicited},
};
use sund_sim::{LogKind, NetCtx, device::DeviceTimerId};

pub const RESOLVE: u16 = 11;
pub const TIMEOUT: u16 = 12;
type Key = (u16, Ip);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Prefix(pub Ip, pub u8);
impl Prefix {
    pub fn parse(s: &str) -> Option<Self> {
        let (addr, len) = s.split_once('/')?;
        let len = len.parse().ok()?;
        (len <= 128).then_some(Self(addr.parse().ok()?, len))
    }
    pub fn network(self) -> Self {
        Self(
            Ip::from(
                u128::from(self.0) & u128::MAX.checked_shl(128 - u32::from(self.1)).unwrap_or(0),
            ),
            self.1,
        )
    }
    pub fn contains(self, ip: Ip) -> bool {
        self.network() == Self(ip, self.1).network()
    }
}
impl std::fmt::Display for Prefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.0, self.1)
    }
}
#[derive(Clone, Debug)]
struct Pending {
    id: u32,
    attempt: u8,
    frames: Vec<Packet>,
}
#[derive(Clone, Debug)]
struct Candidate {
    addr: Ip,
}
#[derive(Clone, Debug, Default)]
pub struct V6 {
    pub auto: bool,
    pub client: Option<dhcp::Client>,
    pub pool: Option<dhcp::Pool>,
    tentative: Option<Candidate>,
    duplicate: Option<Ip>,
    parts: fragments::Queue,
    feedback: udp::Feedback,
    udp: BTreeMap<std::net::SocketAddrV6, crate::sockets::Socket<std::net::SocketAddrV6>>,
    pub scopes: BTreeMap<Prefix, u16>,
    recent: std::collections::VecDeque<redirect::Sent>,
    redirects: BTreeMap<Key, redirect::Path>,
    slaac: BTreeMap<Ip, slaac::Lease>,
    pub prefix_lifetimes: BTreeMap<(u16, Prefix), (u32, u32)>,
    routers: BTreeMap<Ip, routers::Advertisement>,
    discovery: u32,
    lease: u32,
    attempts: u8,
    pub routing: bool,
    checking: BTreeMap<Key, u32>,
    conflicts: std::collections::BTreeSet<Key>,
    nud: BTreeMap<Key, (u32, u8)>,
    secondary: BTreeMap<u16, Vec<Prefix>>,
    periodic: BTreeMap<u16, (u16, u32)>,
    pub lifetime: BTreeMap<u16, u16>,
    pub suppress: std::collections::BTreeSet<u16>,
    pub mtu: BTreeMap<u16, usize>,
    pub addresses: BTreeMap<u16, Prefix>,
    pub routes: BTreeMap<Prefix, Ip>,
    pub neighbors: BTreeMap<Key, (MacAddr, Duration)>,
    pending: BTreeMap<Key, Pending>,
    serial: u32,
    probe: Option<(u32, Ip, Ip)>,
    pub result: Option<bool>,
    reply: Option<Reply>,
}
/// First eight bytes of a transport header quoted by ICMPv6. Sund emits
/// either no extension header or a single eight-byte Jumbo option header.
pub(crate) fn quoted_transport(q: &[u8], proto: u8) -> Option<(&[u8], usize)> {
    if *q.get(6)? == proto {
        return Some((
            q.get(40..48)?,
            40 + u16::from_be_bytes([q[4], q[5]]) as usize,
        ));
    }
    if q.get(4..7)? != [0, 0, 0] || q.get(40..44)? != [proto, 0, 194, 4] {
        return None;
    }
    let len = u32::from_be_bytes(q.get(44..48)?.try_into().ok()?) as usize;
    if !(65544..=sund_packet::ipv6::MAX_MTU - 40).contains(&len) {
        return None;
    }
    Some((q.get(48..56)?, 40 + len))
}
pub(crate) fn tcp_mss(mtu: usize) -> usize {
    // TCP cannot transmit more than its bounded send buffer in one
    // segment. Keep congestion arithmetic bounded on wasm32 as well.
    let mtu = mtu.min(crate::tcp::TX + 68);
    if mtu > 65583 {
        mtu - 68
    } else {
        mtu.min(65575) - 60
    }
}
impl V6 {
    fn next_id(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1);
        self.serial
    }
    pub fn all(&self) -> impl Iterator<Item = (u16, Prefix)> + '_ {
        self.addresses.iter().flat_map(|(&i, &a)| {
            std::iter::once(a)
                .chain(self.secondary.get(&i).into_iter().flatten().copied())
                .map(move |p| (i, p))
        })
    }
    pub fn state(&self, i: u16, ip: Ip) -> &'static str {
        if self.conflicts.contains(&(i, ip)) {
            "duplicate"
        } else if self.checking.contains_key(&(i, ip)) {
            "tentative"
        } else if i == 0 && self.slaac.get(&ip).is_some_and(|l| l.deprecated) {
            "deprecated"
        } else {
            "preferred"
        }
    }
    pub fn active(&self) -> impl Iterator<Item = (u16, Prefix)> + '_ {
        self.all().filter(|(i, a)| {
            matches!(self.state(*i, a.0), "preferred" | "deprecated")
                && !self
                    .conflicts
                    .iter()
                    .any(|(j, x)| j == i && x.is_unicast_link_local())
        })
    }
    pub fn check_address(&mut self, s: &IpStack, c: &mut NetCtx, i: u16, ip: Option<Ip>) {
        let Some(port) = s.interface(i) else { return };
        for addr in std::iter::once(link_local(port.mac)).chain(ip) {
            let key = (i, addr);
            if self.checking.contains_key(&key) {
                continue;
            }
            let token = self.next_id();
            self.conflicts.remove(&key);
            self.checking.insert(key, token);
            c.schedule_timer(Duration::ZERO, DeviceTimerId::new(CHECK, token));
        }
    }
    fn check_timer(&mut self, s: &mut IpStack, c: &mut NetCtx, t: DeviceTimerId) {
        let Some((&key, _)) = self.checking.iter().find(|(_, token)| **token == t.aux) else {
            return;
        };
        let (i, addr) = key;
        if t.kind == CHECK && s.operational(i) {
            let (dst, mac) = solicited(addr);
            let mut body = vec![0; 4];
            body.extend(addr.octets());
            Self::emit(
                s,
                c,
                i,
                mac,
                Packet::icmp(Ip::UNSPECIFIED, dst, 255, 135, &body),
            );
            c.schedule_timer(Duration::from_secs(1), DeviceTimerId::new(READY, t.aux));
        } else {
            self.checking.remove(&key);
        }
    }
    fn source_for(&self, i: u16, ip: Ip) -> Prefix {
        self.active()
            .filter(|(j, _)| *j == i)
            .max_by_key(|(_, a)| {
                (
                    self.state(i, a.0) == "preferred",
                    a.contains(ip),
                    a.1,
                    (u128::from(ip) ^ u128::from(a.0)).leading_zeros(),
                )
            })
            .map_or(self.addresses[&i], |(_, a)| a)
    }
    pub fn add(&mut self, i: u16, a: Prefix) {
        if let Some(primary) = self.addresses.get_mut(&i) {
            if primary.0 == a.0 {
                *primary = a;
                return;
            }
            let other = self.secondary.entry(i).or_default();
            other.retain(|p| p.0 != a.0);
            other.push(a);
        } else {
            self.addresses.insert(i, a);
        }
    }
    pub fn remove(&mut self, i: u16, a: Prefix) -> Result<(), &'static str> {
        if !self.all().any(|pair| pair == (i, a)) {
            return Err("Address not configured");
        }
        if !self
            .all()
            .any(|(port, other)| port == i && other != a && other.network() == a.network())
        {
            self.prefix_lifetimes.remove(&(i, a.network()));
        }
        self.conflicts.remove(&(i, a.0));
        self.checking.remove(&(i, a.0));
        if self.addresses.get(&i) == Some(&a) {
            if let Some(other) = self.secondary.get_mut(&i).filter(|list| !list.is_empty()) {
                self.addresses.insert(i, other.remove(0));
            } else {
                self.set(i, None)
            }
        } else if let Some(other) = self.secondary.get_mut(&i) {
            other.retain(|&p| p != a)
        }
        Ok(())
    }
    pub fn set(&mut self, i: u16, prefix: Option<Prefix>) {
        if i == 0 {
            if !self.auto {
                self.slaac.clear();
                self.routers.clear();
            }
            self.tentative = None;
            self.duplicate = None;
        }
        self.checking
            .retain(|&(j, ip), _| j != i || ip.is_unicast_link_local());
        self.conflicts
            .retain(|&(j, ip)| j != i || ip.is_unicast_link_local());
        self.nud.retain(|&(j, _), _| j != i);
        self.recent.clear();
        self.redirects.retain(|&(j, _), _| i != j);
        self.prefix_lifetimes.retain(|&(j, _), _| j != i);
        self.secondary.remove(&i);
        self.addresses.remove(&i);
        if let Some(p) = prefix {
            self.addresses.insert(i, p);
        }
        self.neighbors.retain(|&(port, _), _| port != i);
        self.pending.retain(|&(port, _), _| port != i);
    }
    pub fn config(&self, pc: bool) -> Vec<String> {
        let mut lines = vec![];
        if pc && self.auto {
            return vec![
                if self.client.is_some() {
                    "ipconfig /dhcp6"
                } else {
                    "ipconfig /auto6"
                }
                .into(),
            ];
        }
        if let Some(pool) = &self.pool {
            lines.push(format!("ipv6 dhcp pool {}", pool.name));
            if let Some(prefix) = pool.network {
                lines.push(format!(" address prefix {prefix}"));
            }
            lines.push("exit".into());
        }
        if self.routing {
            lines.push("ipv6 unicast-routing".into());
        }
        if pc && let Some(a) = self.addresses.get(&0) {
            lines.push(format!("ipconfig /ipv6 {a}"));
        }
        for (net, via) in &self.routes {
            if self.scopes.contains_key(net) {
                continue;
            }
            lines.push(if pc {
                format!("ipconfig /gw6 {via}")
            } else {
                format!("ipv6 route {net} {via}")
            });
        }
        lines
    }
    pub fn connected(&self, s: &IpStack, ip: Ip) -> Option<u16> {
        if ip.is_unicast_link_local() {
            // An unscoped link-local destination is ambiguous on a multihomed router.
            let mut ports = self
                .active()
                .filter(|(i, _)| s.operational(*i))
                .map(|(i, _)| i);
            let port = ports.next()?;
            return ports.all(|i| i == port).then_some(port);
        }
        self.active()
            .filter(|(p, a)| s.operational(*p) && a.contains(ip))
            .max_by_key(|(_, a)| a.1)
            .map(|(p, _)| p)
    }
    pub fn gateway_port(&self, s: &IpStack, prefix: Prefix, via: Ip) -> Option<u16> {
        if let Some(&port) = self.scopes.get(&prefix) {
            return (s.operational(port) && self.active().any(|(j, _)| j == port)).then_some(port);
        }
        self.connected(s, via)
    }
    pub fn lookup(&self, s: &IpStack, dst: Ip) -> Option<Key> {
        let direct = self.connected(s, dst);
        if dst.is_unicast_link_local() {
            return direct.map(|i| (i, dst));
        }
        let best = self
            .routes
            .iter()
            .filter(|(a, _)| a.contains(dst))
            .filter_map(|(a, &gw)| Some((a.1, self.gateway_port(s, *a, gw)?, gw)))
            .max();
        if let Some((len, i, gw)) = best
            && direct.is_none_or(|p| self.source_for(p, dst).1 < len)
        {
            if !self.routing
                && let Some(path) = self.redirects.get(&(i, dst))
                && path.gateway == gw
            {
                return Some((i, path.target));
            }
            return Some((i, gw));
        }
        direct.map(|p| (p, dst))
    }
    fn emit(s: &mut IpStack, c: &mut NetCtx, i: u16, mac: MacAddr, p: Packet) {
        if let Ok(data) = p.encode() {
            let src = s.interface(i).unwrap().mac;
            s.emit(c, i, Frame::new(mac, src, EtherType::Ipv6, data));
        }
    }

    pub(crate) fn local_endpoint(&self, s: &IpStack, a: SocketAddrV6) -> bool {
        if a.flowinfo() != 0 {
            return false;
        }
        if a.ip().is_unicast_link_local() {
            return self.socket_path(s, a).is_some_and(|(_, ip)| ip == *a.ip());
        }
        a.scope_id() == 0
            && (a.ip().is_unspecified()
                || self
                    .active()
                    .any(|(i, x)| s.operational(i) && x.0 == *a.ip()))
    }
    fn socket_path(&self, s: &IpStack, a: SocketAddrV6) -> Option<(u16, Ip)> {
        let dst = *a.ip();
        if a.flowinfo() != 0 || dst.is_multicast() || dst.is_loopback() || dst.is_unspecified() {
            return None;
        }
        if dst.is_unicast_link_local() {
            let i = u16::try_from(a.scope_id().checked_sub(1)?).ok()?;
            let src = link_local(s.interface(i)?.mac);
            return (self.addresses.contains_key(&i)
                && s.operational(i)
                && self.state(i, src) == "preferred")
                .then_some((i, src));
        }
        if a.scope_id() != 0 {
            return None;
        }
        let (i, _) = self.lookup(s, dst)?;
        Some((i, self.source_for(i, dst).0))
    }
    pub(crate) fn tcp_path(&self, s: &IpStack, dst: SocketAddrV6) -> Option<(Ip, usize)> {
        let (i, src) = self.socket_path(s, dst)?;
        Some((src, tcp_mss(self.mtu.get(&i).copied().unwrap_or(1500))))
    }
    pub(crate) fn tcp_emit(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        src: Ip,
        peer: SocketAddrV6,
        data: Vec<u8>,
    ) {
        let Some((i, local)) = self.socket_path(s, peer) else {
            return;
        };
        if peer.ip().is_unicast_link_local() && local != src {
            return;
        }
        self.send_on(
            s,
            c,
            Packet {
                src,
                dst: *peer.ip(),
                data,
                hops: 64,
                next: 6,
                class_flow: 0,
            },
            Some(i),
        )
    }
    fn send(&mut self, s: &mut IpStack, c: &mut NetCtx, p: Packet) {
        self.send_on(s, c, p, None)
    }
    fn send_on(&mut self, s: &mut IpStack, c: &mut NetCtx, p: Packet, zone: Option<u16>) {
        let Some(key) = zone
            .filter(|_| p.dst.is_unicast_link_local())
            .map(|i| (i, p.dst))
            .or_else(|| self.lookup(s, p.dst))
        else {
            c.log(
                LogKind::FrameDrop,
                None,
                format!("IPv6 no route to {}", p.dst),
            );
            return;
        };
        let now = c.now().as_duration();
        if !self.routing && key.1.is_unicast_link_local() && !p.dst.is_unicast_link_local() {
            self.remember_redirect(c, key, &p);
        }
        if let Some(&(mac, until)) = self.neighbors.get(&key) {
            if until <= now && !self.nud.contains_key(&key) {
                let token = self.next_id();
                self.nud.insert(key, (token, 0));
                c.schedule_timer(Duration::from_secs(5), DeviceTimerId::new(NUD, token));
            }
            Self::emit(s, c, key.0, mac, p);
            return;
        }
        if let Some(q) = self.pending.get_mut(&key) {
            // A maximum IPv6 datagram takes 54 fragments at minimum MTU.
            if q.frames.len() < 8 || (p.next == 44 && q.frames.len() < 64 && p.data.len() <= 1460) {
                q.frames.push(p);
            }
            return;
        }
        if self.pending.len() >= 128 {
            c.log(LogKind::FrameDrop, None, "NDP pending limit");
            return;
        }
        let id = self.next_id();
        self.pending.insert(
            key,
            Pending {
                id,
                attempt: 0,
                frames: vec![p],
            },
        );
        self.solicit(s, c, key);
    }
    fn solicit(&mut self, s: &mut IpStack, c: &mut NetCtx, key: Key) {
        let (port, target) = key;
        if !s.operational(port) || self.pending[&key].attempt >= 3 {
            self.redirects.retain(|&(port, _), path| {
                port != key.0 || (path.target != key.1 && path.gateway != key.1)
            });
            if let Some(q) = self.pending.remove(&key) {
                for packet in q.frames {
                    if !self.all().any(|(_, a)| a.0 == packet.src) {
                        self.error(s, c, &packet, 1, 3, 0)
                    }
                }
            }
            c.log(
                LogKind::FrameDrop,
                Some(port),
                format!("NDP resolution failed for {target}"),
            );
            return;
        }
        let source = if target.is_unicast_link_local() {
            link_local(s.interface(port).unwrap().mac)
        } else {
            self.source_for(port, target).0
        };
        let q = self.pending.get_mut(&key).unwrap();
        q.attempt += 1;
        let mut body = vec![0; 4];
        body.extend(target.octets());
        body.extend([1, 1]);
        body.extend(s.interface(port).unwrap().mac.0);
        let (dst, mac) = solicited(target);
        Self::emit(s, c, port, mac, Packet::icmp(source, dst, 255, 135, &body));
        c.schedule_timer(Duration::from_secs(1), DeviceTimerId::new(RESOLVE, q.id));
    }
    pub fn neighbor_state(&self, key: Key, now: Duration) -> &'static str {
        match self.nud.get(&key) {
            Some((_, 0)) => "DELAY",
            Some(_) => "PROBE",
            None if self.neighbors.get(&key).is_some_and(|p| p.1 > now) => "REACHABLE",
            _ => "STALE",
        }
    }
    fn nud_timer(&mut self, s: &mut IpStack, c: &mut NetCtx, token: u32) {
        let Some((&key, &(_, attempt))) = self.nud.iter().find(|(_, v)| v.0 == token) else {
            return;
        };
        let (i, target) = key;
        self.nud.remove(&key);
        let Some(&(mac, _)) = self.neighbors.get(&key) else {
            return;
        };
        if attempt >= 3 || !s.operational(i) || !self.active().any(|(j, _)| i == j) {
            self.redirects.retain(|&(port, _), path| {
                port != key.0 || (path.target != key.1 && path.gateway != key.1)
            });
            self.neighbors.remove(&key);
            if self.auto && i == 0 && self.routers.remove(&target).is_some() {
                self.install_router(s, c);
                self.restart(c, 0);
            }
            return;
        }
        let mut body = vec![0; 4];
        body.extend(target.octets());
        body.extend([1, 1]);
        body.extend(s.interface(i).unwrap().mac.0);
        Self::emit(
            s,
            c,
            i,
            mac,
            Packet::icmp(self.source_for(i, target).0, target, 255, 135, &body),
        );
        self.nud.insert(key, (token, attempt + 1));
        c.schedule_timer(Duration::from_secs(1), DeviceTimerId::new(NUD, token));
    }
    fn learn(&mut self, s: &mut IpStack, c: &mut NetCtx, key: Key, mac: MacAddr) {
        let now = c.now().as_duration();
        self.nud.remove(&key);
        if self.neighbors.len() >= 1024
            && !self.neighbors.contains_key(&key)
            && let Some((expired, _)) = self.neighbors.pop_first()
        {
            self.nud.remove(&expired);
        }
        self.neighbors
            .insert(key, (mac, now + Duration::from_secs(30)));
        if let Some(q) = self.pending.remove(&key) {
            for p in q.frames {
                Self::emit(s, c, key.0, mac, p);
            }
        }
    }
    fn error(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        p: &Packet,
        kind: u8,
        code: u8,
        info: u32,
    ) {
        if p.src.is_unspecified()
            || p.src.is_multicast()
            || p.dst.is_multicast()
            || (p.next == 44
                && p.data.first() == Some(&58)
                && (p.data.len() < 9
                    || p.data[2] != 0
                    || p.data[3] & 0xf8 != 0
                    || p.data[8] < 128
                    || p.data[8] == 137))
            || (p.next == 58 && p.data.first().is_none_or(|&k| k < 128 || k == 137))
        {
            return;
        }
        let zone = self.active().map(|x| x.0).find(|&i| {
            p.src.is_unicast_link_local()
                && s.interface(i).is_some_and(|a| link_local(a.mac) == p.dst)
        });
        let Some((port, _)) = zone.map(|i| (i, p.src)).or_else(|| self.lookup(s, p.src)) else {
            return;
        };
        let Ok(raw) = p.encode() else { return };
        let mut quote = info.to_be_bytes().to_vec();
        quote.extend(raw.iter().take(1232));
        let src = if zone.is_some() {
            p.dst
        } else {
            self.source_for(port, p.src).0
        };
        self.send_on(
            s,
            c,
            Packet::icmp_code(src, p.src, 64, kind, code, &quote),
            zone,
        );
    }
    fn receive(&mut self, s: &mut IpStack, c: &mut NetCtx, i: u16, f: &Frame) {
        let Ok(mut p) = Packet::decode(&f.payload) else {
            return;
        };
        let mac = s.interface(i).unwrap().mac;
        if p.src.is_multicast() || p.hops == 0 || !f.src.is_unicast() {
            return;
        }
        if matches!(p.next, 0 | 44 | 60)
            && f.dst == mac
            && (p.dst == link_local(mac)
                || self.active().any(|(j, a)| a.0 == p.dst && s.operational(j)))
        {
            let Some(full) = self.local_payload(s, c, i, p) else {
                return;
            };
            p = full;
        }
        if p.next == 17
            && p.src.is_unicast_link_local()
            && let Some(m) = sund_packet::dhcp6::Message::decode(&p)
        {
            self.dhcp_rx(s, c, i, f, &p, m);
            return;
        }
        if p.next == 58 && !p.valid_icmp() {
            c.log(LogKind::FrameDrop, Some(i), "Invalid ICMPv6 checksum");
            return;
        }
        if p.next == 58 && matches!(p.data[0], 135 | 136) && self.dad_message(s, c, i, f, &p) {
            return;
        }
        if self.conflicts.contains(&(i, link_local(mac))) {
            return;
        }
        // Only optionless DAD solicitations may use an unspecified source.
        if p.src.is_unspecified() {
            return;
        }
        if p.next == 58 && p.data[0] == 137 {
            return self.receive_redirect(s, c, i, f, &p);
        }
        if p.next == 58 && matches!(p.data[0], 133 | 134) {
            self.discovery_message(s, c, i, f, &p);
            return;
        }
        let Some(_) = self.addresses.get(&i) else {
            return;
        };
        if p.next == 58 && matches!(p.data[0], 135 | 136) {
            if p.hops != 255
                || p.data[1] != 0
                || p.data.len() != 32
                || p.data[25] != 1
                || p.data[26..32] != f.src.0
            {
                return;
            }
            let target = Ip::from(<[u8; 16]>::try_from(&p.data[8..24]).unwrap());
            if p.data[0] == 135
                && (self.active().any(|(j, a)| j == i && a.0 == target)
                    || target == link_local(mac))
                && p.data[24] == 1
                && ((p.dst, f.dst) == solicited(target) || (p.dst == target && f.dst == mac))
            {
                self.learn(s, c, (i, p.src), f.src);
                let mut body = vec![if self.routing { 224 } else { 96 }, 0, 0, 0];
                body.extend(target.octets());
                body.extend([2, 1]);
                body.extend(mac.0);
                Self::emit(s, c, i, f.src, Packet::icmp(target, p.src, 255, 136, &body));
            } else if p.data[0] == 136
                && p.data[24] == 2
                && p.data[4] & 64 != 0
                && target == p.src
                && (p.dst == link_local(mac) || self.active().any(|(j, a)| j == i && a.0 == p.dst))
                && f.dst == mac
                && (self.pending.contains_key(&(i, target)) || self.nud.contains_key(&(i, target)))
            {
                self.learn(s, c, (i, target), f.src);
            }
            return;
        }
        if f.dst != mac || p.dst.is_multicast() {
            return;
        }
        let ours = p.dst == link_local(mac)
            || self
                .active()
                .any(|(port, a)| a.0 == p.dst && s.operational(port));
        if ours {
            if p.next != 58 {
                match p.next {
                    17 => self.receive_udp(s, c, i, &p),
                    6 => self.tcp_receive(s, c, i, &p),
                    0 | 43 | 44 | 50 | 51 | 59 | 60 => {}
                    _ => self.error(s, c, &p, 4, 1, 6),
                }
                return;
            }
            if (1..=4).contains(&p.data[0]) {
                if quoted_transport(&p.data[8..], 6).is_some() {
                    return self.tcp_error(s, c, &p);
                }
                if quoted_transport(&p.data[8..], 17).is_some() {
                    self.udp_error(c, i, &p);
                    return;
                }
                if let Some((id, src, dst)) = self.probe
                    && p.dst == src
                    && p.data.len() >= 56
                    && p.data[8] >> 4 == 6
                    && p.data[14] == 58
                    && p.data[16..32] == src.octets()
                    && p.data[32..48] == dst.octets()
                    && p.data[48..50] == [128, 0]
                    && p.data[52..56] == id.to_be_bytes()
                {
                    let info = u32::from_be_bytes(p.data[4..8].try_into().unwrap());
                    self.reply = Some(Reply {
                        from: p.src,
                        kind: p.data[0],
                        code: p.data[1],
                        info,
                    });
                    self.result = Some(false);
                    self.probe = None;
                }
                return;
            }
            if p.data[1] != 0 {
                return;
            }
            match p.data[0] {
                128 if p.src.is_unicast_link_local()
                    && p.wire_len() <= self.mtu.get(&i).copied().unwrap_or(1500) =>
                {
                    Self::emit(
                        s,
                        c,
                        i,
                        f.src,
                        Packet::icmp(p.dst, p.src, 64, 129, &p.data[4..]),
                    )
                }
                128 if p.data.len() > 65535 => {
                    if self.lookup(s, p.src).is_some_and(|(j, _)| {
                        p.wire_len() <= self.mtu.get(&j).copied().unwrap_or(1500)
                    }) {
                        self.send(s, c, Packet::icmp(p.dst, p.src, 64, 129, &p.data[4..]))
                    }
                }
                128 => self.send_fragmentable(
                    s,
                    c,
                    Packet::icmp(p.dst, p.src, 64, 129, &p.data[4..]),
                    1280,
                    None,
                ),
                129 => {
                    let id = u32::from_be_bytes(p.data[4..8].try_into().unwrap());
                    if self.probe == Some((id, p.dst, p.src)) && p.data[8..].starts_with(b"Sund") {
                        self.reply = Some(Reply {
                            from: p.src,
                            kind: 129,
                            code: 0,
                            info: 0,
                        });
                        self.result = Some(true);
                        self.probe = None;
                    }
                }
                _ => {}
            }
        } else if self.routing && !p.dst.is_unicast_link_local() && !p.src.is_unicast_link_local() {
            if p.hops <= 1 {
                return self.error(s, c, &p, 3, 0, 0);
            }
            let Some((out, next)) = self.lookup(s, p.dst) else {
                return self.error(s, c, &p, 1, 0, 0);
            };
            let mtu = self.mtu.get(&out).copied().unwrap_or(1500);
            if p.wire_len() > mtu {
                return self.error(s, c, &p, 2, 0, mtu as u32);
            }
            if i == out && (next == p.dst || next.is_unicast_link_local()) {
                self.send_redirect(s, c, i, f, &p, next)
            }
            p.hops -= 1;
            self.send(s, c, p);
        }
    }
    pub fn start(&mut self, s: &mut IpStack, c: &mut NetCtx, dst: Ip) -> Result<(), &'static str> {
        self.start_probe(s, c, dst, 64, 52)
    }
    fn start_probe(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        dst: Ip,
        hops: u8,
        size: u16,
    ) -> Result<(), &'static str> {
        if hops == 0 || size < 52 {
            return Err("Invalid hop limit or packet size");
        }
        if dst.is_multicast() || dst.is_unspecified() {
            return Err("Expected a unicast address");
        }
        let (i, _) = self.lookup(s, dst).ok_or("No IPv6 route")?;
        let link = self.mtu.get(&i).copied().unwrap_or(1500);
        if dst.is_unicast_link_local() && usize::from(size) > link {
            return Err("Exceeds link-local MTU");
        }
        self.reply = None;
        let src = if dst.is_unicast_link_local() {
            link_local(s.interface(i).unwrap().mac)
        } else {
            self.source_for(i, dst).0
        };
        let id = self.next_id();
        self.result = None;
        self.probe = Some((id, src, dst));
        let mut body = id.to_be_bytes().to_vec();
        body.extend(b"Sund");
        body.resize(usize::from(size) - 44, 0);
        self.send_fragmentable(
            s,
            c,
            Packet::icmp(src, dst, hops, 128, &body),
            if usize::from(size) > link { 1280 } else { link },
            Some(i),
        );
        c.schedule_timer(Duration::from_secs(4), DeviceTimerId::new(TIMEOUT, id));
        Ok(())
    }
}
impl IpStack {
    pub fn with_v6<T>(&mut self, f: impl FnOnce(&mut V6, &mut IpStack) -> T) -> T {
        let mut state = self.v6.take().unwrap_or_default();
        let out = f(&mut state, self);
        self.v6 = Some(state);
        out
    }
    pub(crate) fn receive_v6(&mut self, c: &mut NetCtx, i: u16, f: &Frame) {
        if self.v6.is_some() {
            self.with_v6(|v, s| v.receive(s, c, i, f));
        }
    }
    pub(crate) fn timer_v6(&mut self, c: &mut NetCtx, t: DeviceTimerId) {
        if self.v6.is_none() {
            return;
        }
        self.with_v6(|v, s| match t.kind {
            CHECK | READY => v.check_timer(s, c, t),
            DISCOVER | dhcp::RETRY
                if s.interface(0)
                    .is_some_and(|p| v.state(0, link_local(p.mac)) != "preferred") =>
            {
                if s.interface(0)
                    .is_some_and(|p| v.state(0, link_local(p.mac)) == "tentative")
                {
                    c.schedule_timer(Duration::from_millis(1001), t);
                }
            }
            slaac::AUTOCHECK..=INVALIDATE if v.auto => v.slaac_timer(s, c, t),
            EXPIRE_PARTS => v.expire_parts(s, c, t.aux),
            REDIRECT_EXPIRE => v.redirects.retain(|_, entry| entry.token != t.aux),
            ADVERTISE => {
                if let Some((&i, &(period, _))) = v.periodic.iter().find(|(_, x)| x.1 == t.aux) {
                    v.advertise(s, c, i, ALL_NODES, NODES_MAC);
                    c.schedule_timer(Duration::from_secs(period.into()), t);
                }
            }
            NUD => v.nud_timer(s, c, t.aux),
            dhcp::ROUTER_EXPIRE if v.auto => v.expire_router(s, c, t.aux),
            dhcp::RETRY..=dhcp::REBIND => v.dhcp_timer(s, c, t),
            DAD if v.client.is_some() && v.lease == t.aux => {
                if let Some(candidate) = v.tentative.take() {
                    if s.operational(0) && c.link_on_port(0).is_some() {
                        v.assign(s, c, candidate)
                    } else {
                        v.dhcp_start(c)
                    }
                }
            }
            DISCOVER if v.auto && v.discovery == t.aux => v.discover(s, c),
            EXPIRE if v.client.is_some() && v.lease == t.aux => {
                c.log(LogKind::Info, Some(0), "DHCPv6 lease expired");
                v.dhcp_start(c);
            }
            RESOLVE => {
                if let Some((&key, _)) = v.pending.iter().find(|(_, q)| q.id == t.aux) {
                    v.solicit(s, c, key);
                }
            }
            TIMEOUT if v.probe.is_some_and(|p| p.0 == t.aux) => {
                v.probe = None;
                v.result = Some(false);
            }
            _ => {}
        })
    }
}

/// Synchronous probe driver shared by CLI and grading. The virtual timers and
/// packets are the same as in a manually stepped network.
pub fn ping(
    net: &mut sund_sim::Network,
    node: sund_core::NodeId,
    ip: Ip,
    count: u8,
) -> Result<u8, &'static str> {
    let mut received = 0;
    for _ in 0..count {
        if probe(net, node, ip, 64, 52)?.is_some_and(|r| r.kind == 129) {
            received += 1
        }
    }
    Ok(received)
}
#[derive(Debug, Clone, Copy)]
pub struct Reply {
    pub from: Ip,
    pub kind: u8,
    pub code: u8,
    pub info: u32,
}
pub fn probe(
    net: &mut sund_sim::Network,
    node: sund_core::NodeId,
    ip: Ip,
    hops: u8,
    size: u16,
) -> Result<Option<Reply>, &'static str> {
    fn endpoint(d: &mut dyn sund_sim::device::Device) -> Option<&mut IpStack> {
        if d.as_any().is::<crate::Pc>() {
            return Some(&mut d.as_any_mut().downcast_mut::<crate::Pc>()?.stack);
        }
        if d.as_any().is::<crate::Switch>() {
            return Some(
                &mut d
                    .as_any_mut()
                    .downcast_mut::<crate::Switch>()?
                    .kernel
                    .svis
                    .as_mut()?
                    .stack,
            );
        }
        Some(&mut d.as_any_mut().downcast_mut::<crate::Router>()?.stack)
    }

    if net
        .act_on_device(node, |d, _| {
            endpoint(d)?.v6.as_ref().map(|v| !v.checking.is_empty())
        })
        .flatten()
        == Some(true)
        && !net.run_bounded(Duration::from_secs(1), 100_000)
    {
        return Err("IPv6 DAD budget exceeded");
    }
    net.act_on_device(node, |d, c| {
        if let Some(sw) = d.as_any_mut().downcast_mut::<crate::Switch>() {
            sw.kernel.sync_svis(c)
        }
        let result = endpoint(d)
            .ok_or("IPv6 unavailable")?
            .with_v6(|v, s| v.start_probe(s, c, ip, hops, size));
        if let Some(sw) = d.as_any_mut().downcast_mut::<crate::Switch>() {
            sw.kernel.drain_svis(c)
        }
        result
    })
    .ok_or("Missing node")??;
    if !net.run_until_done(100_000, |n| {
        n.device_as::<crate::Pc>(node)
            .map(|p| &p.stack)
            .or_else(|| n.device_as::<crate::Router>(node).map(|r| &r.stack))
            .or_else(|| {
                Some(
                    &n.device_as::<crate::Switch>(node)?
                        .kernel
                        .svis
                        .as_ref()?
                        .stack,
                )
            })
            .and_then(|s| s.v6.as_ref()?.result)
            .is_some()
    }) {
        return Err("IPv6 probe budget exceeded");
    }
    Ok(net
        .act_on_device(node, |d, _| endpoint(d)?.v6.as_ref()?.reply)
        .flatten())
}
pub const CHECK: u16 = 24;
pub const READY: u16 = 25;
pub const NUD: u16 = 26;
pub const ADVERTISE: u16 = 27;
pub const REDIRECT_EXPIRE: u16 = 28;
pub const DAD: u16 = 16;
const ALL_NODES: Ip = Ip::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const NODES_MAC: MacAddr = MacAddr([51, 51, 0, 0, 0, 1]);
pub const DISCOVER: u16 = 13;
pub const EXPIRE: u16 = 14;
const ALL_ROUTERS: Ip = Ip::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const ROUTER_MAC: MacAddr = MacAddr([51, 51, 0, 0, 0, 2]);
fn eui64(mac: MacAddr) -> u128 {
    let [a, b, c, d, e, f] = mac.0;
    u64::from_be_bytes([a ^ 2, b, c, 255, 254, d, e, f]).into()
}
pub fn link_local(mac: MacAddr) -> Ip {
    Ip::from((0xfe80u128 << 112) | eui64(mac))
}
impl V6 {
    fn source(&self) -> &'static str {
        if self.client.is_some() {
            "DHCPv6"
        } else {
            "SLAAC"
        }
    }
    pub fn dad_status(&self) -> Option<String> {
        if let Some((i, addr)) = self
            .conflicts
            .iter()
            .find(|(_, a)| a.is_unicast_link_local())
        {
            return Some(format!("Interface {i} duplicate link-local address {addr}"));
        }
        if let Some((addr, _)) = self.slaac.iter().find(|(_, l)| l.tentative) {
            return Some(format!("SLAAC tentative {addr}/64"));
        }
        if let Some(a) = &self.tentative {
            return Some(format!("{} tentative {}/64", self.source(), a.addr));
        }
        self.duplicate
            .map(|a| format!("{} duplicate address {a}", self.source()))
    }
    fn assign(&mut self, s: &mut IpStack, c: &mut NetCtx, a: Candidate) {
        if self.addresses.get(&0) != Some(&Prefix(a.addr, 64)) {
            self.set(0, Some(Prefix(a.addr, 64)));
        }
        self.install_router(s, c);
        c.log(
            LogKind::Info,
            Some(0),
            format!("DHCPv6 bound {}/64", a.addr),
        );
    }
    // Consume DAD probes and all-nodes advertisements before normal NDP
    // processing. Neither message should create a neighbor-cache entry.
    fn dad_message(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        i: u16,
        f: &Frame,
        p: &Packet,
    ) -> bool {
        let probe = p.data[0] == 135 && p.src.is_unspecified();
        let announcement = p.data[0] == 136 && p.dst == ALL_NODES;
        if !probe && !announcement {
            return false;
        }
        if p.hops != 255 || p.data[1] != 0 || p.data.len() < 24 {
            return true;
        }
        let target = Ip::from(<[u8; 16]>::try_from(&p.data[8..24]).unwrap());
        if target.is_multicast() || target.is_unspecified() {
            return true;
        }
        if probe {
            if p.data.len() != 24 || (p.dst, f.dst) != solicited(target) {
                return true;
            }
        } else if f.dst != NODES_MAC
            || p.data[4] & 64 != 0
            || p.src != target
            || !(p.data.len() == 24
                || (p.data.len() == 32 && p.data[24..26] == [2, 1] && p.data[26..] == f.src.0))
        {
            return true;
        }
        if self.checking.remove(&(i, target)).is_some() {
            self.conflicts.insert((i, target));
            c.log(
                LogKind::Info,
                Some(i),
                format!("IPv6 duplicate address {target}"),
            );
            return true;
        }
        if self.conflicts.contains(&(i, target)) {
            return true;
        }
        if i == 0 && self.slaac.get(&target).is_some_and(|l| l.tentative) {
            self.slaac.remove(&target);
            self.duplicate = Some(target);
            c.log(
                LogKind::Info,
                Some(i),
                format!("SLAAC duplicate address {target}"),
            );
            return true;
        }
        if i == 0 && self.tentative.as_ref().is_some_and(|a| a.addr == target) {
            self.tentative = None;
            self.duplicate = Some(target);
            self.lease = self.next_id();
            self.decline(c);
            c.log(
                LogKind::Info,
                Some(i),
                format!("{} duplicate address {target}", self.source()),
            );
        } else if probe
            && (self.active().any(|(j, a)| j == i && a.0 == target)
                || (self.addresses.contains_key(&i)
                    && target == link_local(s.interface(i).unwrap().mac)))
        {
            let mut body = vec![if self.routing { 160 } else { 32 }, 0, 0, 0];
            body.extend(target.octets());
            body.extend([2, 1]);
            body.extend(s.interface(i).unwrap().mac.0);
            Self::emit(
                s,
                c,
                i,
                NODES_MAC,
                Packet::icmp(target, ALL_NODES, 255, 136, &body),
            );
        }
        true
    }
    pub fn autoconfigure(&mut self, c: &mut NetCtx) {
        self.client = None;
        self.routers.clear();
        self.slaac.clear();
        self.lease = self.next_id();
        self.set(0, None);
        self.routes.clear();
        self.auto = true;
        self.restart(c, 0);
    }
    fn restart(&mut self, c: &mut NetCtx, delay: u64) {
        self.discovery = self.next_id();
        self.attempts = 0;
        c.schedule_timer(
            Duration::from_secs(delay),
            DeviceTimerId::new(DISCOVER, self.discovery),
        );
    }
    fn discover(&mut self, s: &mut IpStack, c: &mut NetCtx) {
        let Some(iface) = s.interface(0) else { return };
        let mut body = vec![0, 0, 0, 0, 1, 1];
        body.extend(iface.mac.0);
        Self::emit(
            s,
            c,
            0,
            ROUTER_MAC,
            Packet::icmp(link_local(iface.mac), ALL_ROUTERS, 255, 133, &body),
        );
        self.attempts += 1;
        if self.attempts < 3 {
            c.schedule_timer(
                Duration::from_secs(4),
                DeviceTimerId::new(DISCOVER, self.discovery),
            );
        } else if self.client.is_some() {
            // DHCPv6 leases can succeed before a default router is online.
            self.restart(c, 60);
        }
    }
    pub fn interval(&self, i: u16) -> Option<u16> {
        self.periodic.get(&i).map(|x| x.0)
    }
    pub fn set_interval(
        &mut self,
        c: &mut NetCtx,
        i: u16,
        seconds: Option<u16>,
    ) -> Result<(), &'static str> {
        if let Some(period) = seconds {
            if !(4..=1800).contains(&period) {
                return Err("Expected 4-1800 seconds");
            }
            let token = self.next_id();
            self.periodic.insert(i, (period, token));
            c.schedule_timer(
                Duration::from_secs(period.into()),
                DeviceTimerId::new(ADVERTISE, token),
            );
        } else {
            self.periodic.remove(&i);
        }
        Ok(())
    }
    fn advertise(&self, s: &mut IpStack, c: &mut NetCtx, i: u16, dst: Ip, remote: MacAddr) {
        if !self.routing || !s.operational(i) {
            return;
        }
        let mac = s.interface(i).unwrap().mac;
        if self.state(i, link_local(mac)) != "preferred" {
            return;
        }
        if self.suppress.contains(&i) {
            return;
        }
        let prefixes: std::collections::BTreeSet<_> = self
            .active()
            .filter(|(j, a)| *j == i && a.1 == 64 && !a.0.is_unicast_link_local())
            .map(|(_, a)| a.network())
            .collect();
        if prefixes.is_empty() {
            return;
        }
        // RA fixed fields, source link-layer address, autonomous on-link prefix.
        let mut body = vec![64, 0, 0, 180, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1];
        body[2..4].copy_from_slice(&self.lifetime.get(&i).copied().unwrap_or(180).to_be_bytes());
        if self.pool.as_ref().is_some_and(|p| p.interface == Some(i)) {
            body[1] = 128;
        }
        body.extend(mac.0);
        let prefixes: Vec<_> = prefixes.into_iter().collect();
        for batch in prefixes.chunks(32) {
            body.truncate(20);
            for net in batch {
                let (valid, preferred) = self
                    .prefix_lifetimes
                    .get(&(i, *net))
                    .copied()
                    .unwrap_or((180, 120));
                body.extend([3, 4, 64, 192]);
                body.extend(valid.to_be_bytes());
                body.extend(preferred.to_be_bytes());
                body.extend([0; 4]);
                body.extend(net.0.octets());
            }
            Self::emit(
                s,
                c,
                i,
                remote,
                Packet::icmp(link_local(mac), dst, 255, 134, &body),
            );
        }
    }
    fn discovery_message(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        i: u16,
        f: &Frame,
        p: &Packet,
    ) {
        let mac = s.interface(i).unwrap().mac;
        if p.hops != 255 || p.data[1] != 0 || !p.src.is_unicast_link_local() {
            return;
        }
        if p.data[0] == 133
            && self.routing
            && p.dst == ALL_ROUTERS
            && f.dst == ROUTER_MAC
            && p.data.len() == 16
            && p.data[8..10] == [1, 1]
            && p.data[10..] == f.src.0
        {
            self.advertise(s, c, i, p.src, f.src);
        } else if self.auto
            && p.data[0] == 134
            && i == 0
            && ((p.dst == link_local(mac) && f.dst == mac)
                || (p.dst == ALL_NODES && f.dst == NODES_MAC))
            && p.data.len() >= 16
        {
            self.process_ra(s, c, p, f)
        }
    }
    fn probe_candidate(&mut self, s: &mut IpStack, c: &mut NetCtx, a: Candidate) {
        let addr = a.addr;
        if self.addresses.get(&0) == Some(&Prefix(addr, 64)) {
            self.assign(s, c, a);
        } else {
            self.set(0, None);
            self.routes.clear();
            self.tentative = Some(a);
            let (dst, ether) = solicited(addr);
            let mut body = vec![0; 4];
            body.extend(addr.octets());
            Self::emit(
                s,
                c,
                0,
                ether,
                Packet::icmp(Ip::UNSPECIFIED, dst, 255, 135, &body),
            );
            c.schedule_timer(Duration::from_secs(1), DeviceTimerId::new(DAD, self.lease));
            c.log(
                LogKind::Info,
                Some(0),
                format!("{} tentative {addr}", self.source()),
            );
        }
    }
}
