//! IPv6 unicast datagrams use the same bounded application queues as IPv4.
use super::*;
use crate::sockets::{Datagram, Socket, allocate_port};
use std::net::SocketAddrV6 as Addr;
use sund_packet::udp::UdpDatagram;

#[derive(Clone, Debug)]
struct Sent {
    addr: Addr,
    size: usize,
    zone: u32,
    src: Ip,
    dst: Ip,
    header: [u8; 8],
    until: Duration,
}
#[derive(Clone, Debug, Default)]
pub(super) struct Feedback {
    recent: std::collections::VecDeque<Sent>,
    errors: BTreeMap<Addr, Reply>,
    mtu: BTreeMap<(Ip, u32), (usize, Duration)>,
}
fn endpoint(ip: Ip, port: u16) -> Addr {
    Addr::new(ip, port, 0, 0)
}
fn valid(a: Addr) -> bool {
    (a.scope_id() != 0) == a.ip().is_unicast_link_local()
        && a.flowinfo() == 0
        && !a.ip().is_multicast()
        && !a.ip().is_loopback()
        && !a.ip().is_unspecified()
}
impl IpStack {
    pub fn udp6_bind(&mut self, mut addr: Addr) -> Result<Addr, &'static str> {
        self.with_v6(|v, s| {
            if !v.local_endpoint(s, addr) {
                return Err("address unavailable");
            }
            if v.udp.len() >= 256 {
                return Err("socket limit reached");
            }
            let port = allocate_port(addr.port(), |port| {
                matches!(port, 546 | 547)
                    || v.udp.keys().any(|a| {
                        a.port() == port
                            && (a.ip().is_unspecified()
                                || addr.ip().is_unspecified()
                                || (a.ip() == addr.ip() && a.scope_id() == addr.scope_id()))
                    })
            })?;
            addr.set_port(port);
            v.udp.insert(addr, Socket::default());
            Ok(addr)
        })
    }
    pub fn udp6_connect(&mut self, addr: Addr, peer: Option<Addr>) -> Result<(), &'static str> {
        if peer.is_some_and(|p| {
            !valid(p)
                || (!addr.ip().is_unspecified() && addr.scope_id() != p.scope_id())
                || (p.scope_id() > 0
                    && self
                        .v6
                        .as_ref()
                        .and_then(|v| v.socket_path(self, p))
                        .is_none())
                || p.port() == 0
        }) {
            return Err("invalid IPv6 peer");
        }
        let v = self.v6.as_mut().ok_or("not bound")?;
        v.udp.get_mut(&addr).ok_or("not bound")?.peer = peer;
        v.feedback.recent.retain(|r| r.addr != addr);
        v.feedback.errors.remove(&addr);
        Ok(())
    }
    pub fn udp6_recv_from(&mut self, addr: Addr) -> Option<Datagram<Addr>> {
        self.v6.as_mut()?.udp.get_mut(&addr)?.recv()
    }
    /// Consume the last correlated asynchronous ICMPv6 error on a socket.
    pub fn udp6_take_error(&mut self, addr: Addr) -> Option<Reply> {
        self.v6.as_mut()?.feedback.errors.remove(&addr)
    }
    pub fn udp6_close(&mut self, addr: Addr) -> bool {
        let Some(v) = self.v6.as_mut() else {
            return false;
        };
        v.feedback.errors.remove(&addr);
        v.feedback.recent.retain(|r| r.addr != addr);
        v.udp.remove(&addr).is_some()
    }
    pub fn udp6_send_to(
        &mut self,
        c: &mut NetCtx,
        addr: Addr,
        peer: Option<Addr>,
        payload: Vec<u8>,
    ) -> Result<(), &'static str> {
        self.with_v6(|v, s| v.send_udp(s, c, addr, peer, payload, false))
    }
    /// Permit source fragmentation at the IPv6 minimum MTU.
    pub fn udp6_send_fragmented(
        &mut self,
        c: &mut NetCtx,
        addr: Addr,
        peer: Option<Addr>,
        payload: Vec<u8>,
    ) -> Result<(), &'static str> {
        self.with_v6(|v, s| v.send_udp(s, c, addr, peer, payload, true))
    }
    pub fn udp6_echo(&mut self, addr: Addr) -> Result<Addr, &'static str> {
        if addr.port() != 7 {
            return Err("UDP echo uses port 7");
        }
        let bound = self.udp6_bind(addr)?;
        self.v6.as_mut().unwrap().udp.get_mut(&bound).unwrap().echo = true;
        Ok(bound)
    }
}
impl V6 {
    fn send_udp(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        addr: Addr,
        peer: Option<Addr>,
        payload: Vec<u8>,
        fragment: bool,
    ) -> Result<(), &'static str> {
        let peer = self.udp.get(&addr).ok_or("not bound")?.destination(peer)?;
        if !valid(peer) || peer.port() == 0 {
            return Err("invalid IPv6 peer");
        }
        let dst = *peer.ip();
        let (i, local) = self.socket_path(s, peer).ok_or("no IPv6 route")?;
        let now = c.now().as_duration();
        let link = self.mtu.get(&i).copied().unwrap_or(1500);
        let mtu = self
            .feedback
            .mtu
            .get(&(dst, peer.scope_id()))
            .filter(|(_, until)| *until > now)
            .map_or(link, |(m, _)| link.min(*m));
        let jumbo = payload.len() > 65527;
        let size = payload.len() + if jumbo { 56 } else { 48 };
        if size > sund_packet::ipv6::MAX_MTU || ((jumbo || !fragment) && size > mtu) {
            return Err("exceeds IPv6 MTU");
        }
        let src = if addr.ip().is_unspecified() {
            local
        } else if addr.scope_id() == peer.scope_id() && self.local_endpoint(s, addr) {
            *addr.ip()
        } else {
            return Err("address unavailable");
        };
        let udp = UdpDatagram::new(addr.port(), peer.port(), payload)
            .with_checksum(src.into(), dst.into());
        let data = udp.encode();
        if self.feedback.recent.len() >= 128 {
            self.feedback.recent.pop_front();
        }
        self.feedback.recent.push_back(Sent {
            size,
            zone: peer.scope_id(),
            addr,
            src,
            dst,
            header: data[..8].try_into().unwrap(),
            until: now + Duration::from_secs(60),
        });
        self.send_fragmentable(
            s,
            c,
            Packet {
                src,
                dst,
                next: 17,
                hops: 64,
                class_flow: 0,
                data,
            },
            if fragment && !jumbo { 1280 } else { mtu },
            Some(i),
        );
        Ok(())
    }
    // Quotes may be truncated after the UDP header and the hop limit is
    // decremented in flight. Match both addresses, ports, length and checksum.
    pub(super) fn udp_error(&mut self, c: &NetCtx, i: u16, p: &Packet) {
        let q = &p.data[8..];
        if q.len() < 48 || q[0] >> 4 != 6 || p.dst.octets() != q[8..24] {
            return;
        }
        let now = c.now().as_duration();
        let (header, size) = if q[6] == 0 {
            if q.len() < 56 || q[4..6] != [0, 0] || q[40..44] != [17, 0, 194, 4] {
                return;
            }
            let len = u32::from_be_bytes(q[44..48].try_into().unwrap()) as usize;
            if !(65544..=sund_packet::ipv6::MAX_MTU - 40).contains(&len) {
                return;
            }
            (&q[48..56], 40 + len)
        } else {
            (&q[40..48], 40 + u16::from_be_bytes([q[4], q[5]]) as usize)
        };
        let Some(index) = self.feedback.recent.iter().position(|r| {
            r.zone == endpoint_on(i, p.dst, 0).scope_id()
                && r.until > now
                && r.src == p.dst
                && r.dst.octets() == q[24..40]
                && r.size == size
                && r.header == header
        }) else {
            return;
        };
        let info = u32::from_be_bytes(p.data[4..8].try_into().unwrap());
        let kind = p.data[0];
        let code = p.data[1];
        if kind == 2 && (code != 0 || info < 1280 || info >= size as u32) {
            return;
        }
        let sent = self.feedback.recent.remove(index).unwrap();
        if kind == 2 {
            self.feedback.mtu.retain(|_, (_, until)| *until > now);
            if self.feedback.mtu.len() < 256
                || self.feedback.mtu.contains_key(&(sent.dst, sent.zone))
            {
                let entry = self
                    .feedback
                    .mtu
                    .entry((sent.dst, sent.zone))
                    .or_insert((info as usize, now + Duration::from_secs(600)));
                entry.0 = entry.0.min(info as usize);
            }
        }
        self.feedback.errors.insert(
            sent.addr,
            Reply {
                from: p.src,
                kind,
                code,
                info,
            },
        );
    }
    pub(super) fn receive_udp(&mut self, s: &mut IpStack, c: &mut NetCtx, i: u16, p: &Packet) {
        let Ok(udp) = UdpDatagram::decode(&p.data) else {
            return;
        };
        if !udp.verify_checksum(p.src.into(), p.dst.into()) {
            c.log(LogKind::FrameDrop, None, "invalid IPv6 UDP checksum");
            return;
        }
        let source = endpoint_on(i, p.src, udp.src_port);
        let destination = endpoint_on(i, p.dst, udp.dst_port);
        let bound = if self.udp.contains_key(&destination) {
            destination
        } else {
            endpoint(Ip::UNSPECIFIED, udp.dst_port)
        };
        let Some(socket) = self.udp.get_mut(&bound) else {
            return self.error(s, c, p, 1, 4, 0);
        };
        if socket.echo {
            if source.port() != 7 && source.ip() != destination.ip() {
                let _ = self.send_udp(s, c, bound, Some(source), udp.payload, true);
            }
        } else {
            socket.deliver(
                c,
                Datagram {
                    source,
                    destination,
                    payload: udp.payload,
                },
            )
        }
    }
}
