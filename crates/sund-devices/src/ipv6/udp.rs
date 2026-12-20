//! IPv6 unicast datagrams use the same bounded application queues as IPv4.
use super::*;
use crate::sockets::{Datagram, Socket, allocate_port};
use std::net::SocketAddrV6 as Addr;
use sund_packet::udp::UdpDatagram;

#[derive(Clone, Debug)]
struct Sent {
    addr: Addr,
    src: Ip,
    dst: Ip,
    header: [u8; 8],
    until: Duration,
}
#[derive(Clone, Debug, Default)]
pub(super) struct Feedback {
    recent: std::collections::VecDeque<Sent>,
    errors: BTreeMap<Addr, Reply>,
    mtu: BTreeMap<Ip, (u16, Duration)>,
}
fn endpoint(ip: Ip, port: u16) -> Addr {
    Addr::new(ip, port, 0, 0)
}
fn global(a: Addr) -> bool {
    a.scope_id() == 0
        && a.flowinfo() == 0
        && !a.ip().is_unicast_link_local()
        && !a.ip().is_multicast()
        && !a.ip().is_loopback()
        && !a.ip().is_unspecified()
}
impl IpStack {
    pub fn udp6_bind(&mut self, mut addr: Addr) -> Result<Addr, &'static str> {
        self.with_v6(|v, s| {
            if addr != endpoint(Ip::UNSPECIFIED, addr.port())
                && !(global(addr) && v.owns(s, *addr.ip()))
            {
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
                                || a.ip() == addr.ip())
                    })
            })?;
            addr.set_port(port);
            v.udp.insert(addr, Socket::default());
            Ok(addr)
        })
    }
    pub fn udp6_connect(&mut self, addr: Addr, peer: Option<Addr>) -> Result<(), &'static str> {
        if peer.is_some_and(|p| !global(p) || p.port() == 0) {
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
    fn owns(&self, s: &IpStack, ip: Ip) -> bool {
        self.active().any(|(i, a)| s.operational(i) && a.0 == ip)
    }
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
        if !global(peer) || peer.port() == 0 {
            return Err("invalid IPv6 peer");
        }
        let dst = *peer.ip();
        let (i, _) = self.lookup(s, dst).ok_or("no IPv6 route")?;
        let now = c.now().as_duration();
        let link = self.mtu.get(&i).copied().unwrap_or(1500);
        let mtu = self
            .feedback
            .mtu
            .get(&dst)
            .filter(|(_, until)| *until > now)
            .map_or(link, |(m, _)| link.min(*m));
        if payload.len() > 65527 || (!fragment && payload.len() > usize::from(mtu) - 48) {
            return Err("exceeds IPv6 MTU");
        }
        let src = if addr.ip().is_unspecified() {
            self.source_for(i, dst).0
        } else if self.owns(s, *addr.ip()) {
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
            if fragment { 1280 } else { mtu },
        );
        Ok(())
    }
    // Quotes may be truncated after the UDP header and the hop limit is
    // decremented in flight. Match both addresses, ports, length and checksum.
    pub(super) fn udp_error(&mut self, c: &NetCtx, p: &Packet) {
        let q = &p.data[8..];
        if q.len() < 48 || q[0] >> 4 != 6 || q[4..6] != q[44..46] || p.dst.octets() != q[8..24] {
            return;
        }
        let now = c.now().as_duration();
        let Some(index) = self.feedback.recent.iter().position(|r| {
            r.until > now && r.src == p.dst && r.dst.octets() == q[24..40] && r.header == q[40..48]
        }) else {
            return;
        };
        let info = u32::from_be_bytes(p.data[4..8].try_into().unwrap());
        let kind = p.data[0];
        let code = p.data[1];
        if kind == 2
            && (code != 0
                || info < 1280
                || info >= 40 + u32::from(u16::from_be_bytes([q[4], q[5]])))
        {
            return;
        }
        let sent = self.feedback.recent.remove(index).unwrap();
        if kind == 2 {
            self.feedback.mtu.retain(|_, (_, until)| *until > now);
            if self.feedback.mtu.len() < 256 || self.feedback.mtu.contains_key(&sent.dst) {
                let entry = self
                    .feedback
                    .mtu
                    .entry(sent.dst)
                    .or_insert((info as u16, now + Duration::from_secs(600)));
                entry.0 = entry.0.min(info as u16);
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
    pub(super) fn receive_udp(&mut self, s: &mut IpStack, c: &mut NetCtx, p: &Packet) {
        let Ok(udp) = UdpDatagram::decode(&p.data) else {
            return;
        };
        if !udp.verify_checksum(p.src.into(), p.dst.into()) {
            c.log(LogKind::FrameDrop, None, "invalid IPv6 UDP checksum");
            return;
        }
        let source = endpoint(p.src, udp.src_port);
        let destination = endpoint(p.dst, udp.dst_port);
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
