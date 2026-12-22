//! Nonblocking datagram endpoints. Queues are part of the simulation snapshot.
use crate::IpStack;
use std::{
    collections::{BTreeMap, VecDeque},
    net::{Ipv4Addr, SocketAddrV4 as Addr},
};
use sund_packet::udp::UdpDatagram;
use sund_sim::NetCtx;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram<A = Addr> {
    pub source: A,
    pub destination: A,
    pub payload: Vec<u8>,
}
#[derive(Clone, Debug)]
pub(crate) struct Socket<A = Addr> {
    pub(crate) peer: Option<A>,
    queue: VecDeque<Datagram<A>>,
    bytes: usize,
    pub(crate) echo: bool,
}
impl<A> Default for Socket<A> {
    fn default() -> Self {
        Self {
            peer: None,
            queue: VecDeque::new(),
            bytes: 0,
            echo: false,
        }
    }
}
impl<A: Copy + Eq> Socket<A> {
    pub(crate) fn recv(&mut self) -> Option<Datagram<A>> {
        let d = self.queue.pop_front()?;
        self.bytes -= d.payload.len();
        Some(d)
    }
    pub(crate) fn deliver(&mut self, c: &mut NetCtx, d: Datagram<A>) {
        if self.peer.is_some_and(|p| p != d.source) {
            return;
        }
        // A single jumbo may exceed the normal aggregate queue budget.
        // Never stack another datagram behind an oversized one.
        if self.queue.is_empty()
            || (self.queue.len() < 128 && self.bytes.saturating_add(d.payload.len()) <= 262144)
        {
            self.bytes += d.payload.len();
            self.queue.push_back(d);
        } else {
            c.log(sund_sim::LogKind::FrameDrop, None, "UDP receive queue full");
        }
    }
    pub(crate) fn destination(&self, peer: Option<A>) -> Result<A, &'static str> {
        let dest = peer.or(self.peer).ok_or("destination required")?;
        if self.peer.is_some_and(|p| p != dest) {
            return Err("connected to another peer");
        }
        Ok(dest)
    }
}
pub(crate) fn allocate_port(port: u16, busy: impl Fn(u16) -> bool) -> Result<u16, &'static str> {
    if port == 0 {
        (49152..=65535).find(|p| !busy(*p)).ok_or("no free ports")
    } else if busy(port) {
        Err("port in use")
    } else {
        Ok(port)
    }
}

impl IpStack {
    /// Bind a local IPv4 endpoint. Port zero selects an available ephemeral port.
    pub fn udp_bind(&mut self, mut addr: Addr) -> Result<Addr, &'static str> {
        if !addr.ip().is_unspecified() && !self.owns_ip(*addr.ip()) {
            return Err("address unavailable");
        }
        let sockets = self.udp_sockets.get_or_insert_with(BTreeMap::new);
        if sockets.len() >= 256 {
            return Err("socket limit reached");
        }
        let busy = |port| {
            matches!(port, 53 | 67 | 68 | 520)
                || self.dns_queries.iter().any(|q| q.src_port == port)
                || sockets.keys().any(|s| {
                    s.port() == port
                        && (s.ip().is_unspecified()
                            || addr.ip().is_unspecified()
                            || s.ip() == addr.ip())
                })
        };
        let port = allocate_port(addr.port(), busy)?;
        addr.set_port(port);
        sockets.insert(addr, Socket::default());
        Ok(addr)
    }
    pub fn udp_connect(&mut self, addr: Addr, peer: Option<Addr>) -> Result<(), &'static str> {
        self.udp_sockets
            .as_mut()
            .and_then(|m| m.get_mut(&addr))
            .ok_or("not bound")?
            .peer = peer;
        Ok(())
    }
    pub fn udp_close(&mut self, addr: Addr) -> bool {
        self.udp_sockets
            .as_mut()
            .and_then(|m| m.remove(&addr))
            .is_some()
    }
    pub fn udp_recv_from(&mut self, addr: Addr) -> Option<Datagram> {
        let s = self.udp_sockets.as_mut()?.get_mut(&addr)?;
        s.recv()
    }
    pub fn udp_send_to(
        &mut self,
        c: &mut NetCtx,
        addr: Addr,
        peer: Option<Addr>,
        data: Vec<u8>,
    ) -> Result<(), &'static str> {
        let socket = self
            .udp_sockets
            .as_ref()
            .and_then(|m| m.get(&addr))
            .ok_or("not bound")?;
        let peer = socket.destination(peer)?;
        if peer.port() == 0
            || peer.ip().is_unspecified()
            || peer.ip().is_multicast()
            || peer.ip().is_broadcast()
        {
            return Err("invalid unicast destination");
        }
        if data.len() > 65507 {
            return Err("datagram too large");
        }
        let dst = *peer.ip();
        let src = if addr.ip().is_unspecified() {
            self.lookup_route(dst)
                .and_then(|r| self.interface(r.out_iface)?.ip)
                .ok_or("no route")?
        } else if self.owns_ip(*addr.ip()) {
            *addr.ip()
        } else {
            return Err("address unavailable");
        };
        let udp =
            UdpDatagram::new(addr.port(), peer.port(), data).with_checksum(src.into(), dst.into());
        self.send_ipv4_from(
            c,
            src,
            dst,
            sund_packet::ipv4::Ipv4Protocol::Udp,
            udp.encode(),
        )
        .map_err(|_| "UDP send failed")
    }
    /// A simple service using the same port ownership and delivery path as user sockets.
    pub fn udp_echo(&mut self, addr: Addr) -> Result<Addr, &'static str> {
        if addr.port() != 7 {
            return Err("UDP echo uses port 7");
        }
        let bound = self.udp_bind(addr)?;
        self.udp_sockets
            .as_mut()
            .unwrap()
            .get_mut(&bound)
            .unwrap()
            .echo = true;
        Ok(bound)
    }
    pub(crate) fn dispatch_udp(
        &mut self,
        c: &mut NetCtx,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        udp: UdpDatagram,
    ) -> bool {
        let Some(map) = self.udp_sockets.as_mut() else {
            return false;
        };
        let source = Addr::new(src, udp.src_port);
        let destination = Addr::new(dst, udp.dst_port);
        let bound = if map.contains_key(&destination) {
            destination
        } else {
            Addr::new(Ipv4Addr::UNSPECIFIED, udp.dst_port)
        };
        let Some(s) = map.get_mut(&bound) else {
            return false;
        };
        if s.peer.is_some_and(|p| p != source) {
            return true;
        }
        if s.echo {
            if !dst.is_broadcast() && src != dst && source.port() != bound.port() {
                let _ = self.udp_send_to(c, bound, Some(source), udp.payload);
            }
        } else {
            s.deliver(
                c,
                Datagram {
                    source,
                    destination,
                    payload: udp.payload,
                },
            );
        }
        true
    }
}
