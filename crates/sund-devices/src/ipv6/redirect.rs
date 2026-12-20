//! ICMPv6 Redirects for a better first hop (RFC 4861 section 8).
use super::*;

#[derive(Debug, Clone)]
pub(super) struct Sent {
    via: Key,
    src: Ip,
    dst: Ip,
    next: u8,
    len: usize,
    head: [u8; 8],
    until: Duration,
}
#[derive(Debug, Clone)]
pub(super) struct Path {
    pub gateway: Ip,
    pub target: Ip,
    pub token: u32,
}
impl V6 {
    pub(super) fn remember_redirect(&mut self, c: &NetCtx, via: Key, p: &Packet) {
        if p.data.len() < 8 || !self.active().any(|(j, a)| j == via.0 && a.0 == p.src) {
            return;
        }
        if self.recent.len() >= 128 {
            self.recent.pop_front();
        }
        self.recent.push_back(Sent {
            via,
            src: p.src,
            dst: p.dst,
            next: p.next,
            len: p.data.len(),
            head: p.data[..8].try_into().unwrap(),
            until: c.now().as_duration() + Duration::from_secs(60),
        });
    }
    // Quote as much of the
    // original packet as fits inside the IPv6 minimum MTU.
    pub(super) fn send_redirect(
        &self,
        s: &mut IpStack,
        c: &mut NetCtx,
        i: u16,
        f: &Frame,
        p: &Packet,
        target: Ip,
    ) {
        if !self.active().any(|(j, a)| i == j && a.contains(p.src))
            || p.src == p.dst
            || p.src.is_loopback()
            || p.dst.is_unspecified()
            || (p.next == 58 && (p.data[0] < 128 || p.data[0] == 137))
        {
            return;
        }
        let source = link_local(s.interface(i).unwrap().mac);
        if target == source || self.state(i, source) != "preferred" {
            return;
        }
        let mut body = vec![0; 4];
        body.extend(target.octets());
        body.extend(p.dst.octets());
        let size = (40 + p.data.len()).min(1192);
        let units = 1 + size.div_ceil(8);
        body.extend([4, units as u8, 0, 0, 0, 0, 0, 0]);
        body.extend(&f.payload[..size]);
        body.resize(36 + units * 8, 0);
        Self::emit(s, c, i, f.src, Packet::icmp(source, p.src, 255, 137, &body));
    }

    pub(super) fn receive_redirect(
        &mut self,
        s: &IpStack,
        c: &mut NetCtx,
        i: u16,
        f: &Frame,
        p: &Packet,
    ) {
        if self.routing
            || p.hops != 255
            || !p.src.is_unicast_link_local()
            || p.data[1] != 0
            || p.data.len() < 40
            || f.dst != s.interface(i).unwrap().mac
            || !self.active().any(|(j, a)| j == i && a.0 == p.dst)
            || self.neighbors.get(&(i, p.src)).is_none_or(|n| n.0 != f.src)
        {
            return;
        }
        let dst = Ip::from(<[u8; 16]>::try_from(&p.data[24..40]).unwrap());
        let target = Ip::from(<[u8; 16]>::try_from(&p.data[8..24]).unwrap());
        if (target != dst && !target.is_unicast_link_local())
            || target == p.src
            || target == link_local(f.dst)
            || dst.is_unicast_link_local()
            || self.active().any(|(_, a)| a.0 == dst)
            || dst.is_multicast()
            || dst.is_unspecified()
            || self.lookup(s, dst) != Some((i, p.src))
        {
            return;
        }
        let mut options = &p.data[40..];
        let mut matched = false;
        while !options.is_empty() {
            let Some(&units) = options.get(1) else { return };
            let n = usize::from(units) * 8;
            if n == 0 || n > options.len() {
                return;
            }
            if options[0] == 4 {
                if matched || n < 56 {
                    return;
                }
                let q = &options[8..n];
                if q[0] >> 4 != 6
                    || q[8..24] != p.dst.octets()
                    || q[24..40] != dst.octets()
                    || !self.recent.iter().any(|r| {
                        r.via == (i, p.src)
                            && r.src == p.dst
                            && r.dst == dst
                            && r.next == q[6]
                            && r.len == usize::from(u16::from_be_bytes([q[4], q[5]]))
                            && r.head == q[40..48]
                            && r.until > c.now().as_duration()
                    })
                {
                    return;
                }
                matched = true;
            }
            options = &options[n..];
        }
        if !matched || self.redirects.len() >= 128 {
            return;
        }
        let token = self.next_id();
        let gateway = self.redirects.get(&(i, dst)).map_or(p.src, |r| r.gateway);
        self.redirects.insert(
            (i, dst),
            Path {
                gateway,
                target,
                token,
            },
        );
        c.schedule_timer(
            Duration::from_secs(600),
            DeviceTimerId::new(REDIRECT_EXPIRE, token),
        );
        c.log(
            LogKind::Info,
            Some(i),
            format!("IPv6 redirect installed for {dst} via {target}"),
        );
    }
}
