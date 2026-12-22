//! IPv6 adapter for the shared transport engine.
use super::*;
use crate::ipv6::{V6, endpoint_on};
use sund_packet::ipv6::Packet;

impl V6 {
    pub(crate) fn tcp_receive(&mut self, s: &mut IpStack, c: &mut NetCtx, i: u16, p: &Packet) {
        let Some((_, mss)) = self.tcp_path(s, endpoint_on(i, p.src, 0)) else {
            return;
        };
        if p.src.is_unicast_link_local() != p.dst.is_unicast_link_local()
            || sund_packet::checksum::pseudo_header_checksum(
                &p.src.octets(),
                &p.dst.octets(),
                6,
                &p.data,
            ) != 0
        {
            c.log(
                LogKind::FrameDrop,
                None,
                "Invalid TCP/IPv6 endpoint or checksum",
            );
            return;
        }
        let Ok(seg) = Segment::decode(&p.data) else {
            return;
        };
        let key = Key {
            local: endpoint_on(i, p.dst, seg.dst_port).into(),
            peer: endpoint_on(i, p.src, seg.src_port).into(),
        };
        let out = s.tcp_input(c, key, seg, mss);
        self.emit_segments(s, c, key, out);
    }
    fn emit_segments(&mut self, s: &mut IpStack, c: &mut NetCtx, key: Key, out: Vec<Segment>) {
        let (Addr::V6(local), Addr::V6(peer)) = (key.local, key.peer) else {
            return;
        };
        for mut seg in out {
            seg.checksum = seg.compute_checksum(key.local.ip(), key.peer.ip());
            self.tcp_emit(s, c, *local.ip(), peer, seg.encode());
        }
    }
    pub(crate) fn tcp_error(&mut self, s: &mut IpStack, c: &mut NetCtx, p: &Packet) {
        let q = &p.data[8..];
        if p.data[..2] != [2, 0] || q.len() < 48 || q[0] >> 4 != 6 || q[8..24] != p.dst.octets() {
            return;
        }
        let mtu = u32::from_be_bytes(p.data[4..8].try_into().unwrap());
        let Some((h, size)) = crate::ipv6::quoted_transport(q, 6) else {
            return;
        };
        if mtu < 1280 || mtu >= size as u32 {
            return;
        }
        let ip = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&q[24..40]).unwrap()));
        let key = Key {
            local: Addr::new(p.dst.into(), u16::from_be_bytes([h[0], h[1]])),
            peer: Addr::new(ip, u16::from_be_bytes([h[2], h[3]])),
        };
        let seq = u32::from_be_bytes(h[4..8].try_into().unwrap());
        let Some(x) = s.tcp.as_ref().and_then(|t| t.streams.get(&key)) else {
            return;
        };
        if seq.wrapping_sub(x.una) as usize >= x.flight() {
            return;
        }
        for (key, out) in s.resegment(c, ip, crate::ipv6::tcp_mss(mtu as usize)) {
            self.emit_segments(s, c, key, out);
        }
    }
}
