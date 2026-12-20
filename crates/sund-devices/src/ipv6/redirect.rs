//! ICMPv6 Redirects for a better on-link path (RFC 4861 section 8).
use super::*;

impl V6 {
    // The router knows this destination is on link. Quote as much of the
    // original packet as fits inside the IPv6 minimum MTU.
    pub(super) fn send_redirect(
        &self,
        s: &mut IpStack,
        c: &mut NetCtx,
        i: u16,
        f: &Frame,
        p: &Packet,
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
        if self.state(i, source) != "preferred" {
            return;
        }
        let mut body = vec![0; 4];
        body.extend(p.dst.octets()); // Target equals Destination for an on-link host.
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
        if p.data[8..24] != dst.octets()
            || dst.is_multicast()
            || dst.is_unspecified()
            || self.lookup(s, dst) != Some((i, p.src))
        {
            return;
        }
        // Only install a shortcut for traffic we can correlate to a live echo probe.
        let Some((id, local, remote)) = self.probe else {
            return;
        };
        if local != p.dst || remote != dst {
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
                    || q[6] != 58
                    || q[8..24] != local.octets()
                    || q[24..40] != dst.octets()
                    || q[40..42] != [128, 0]
                    || q[44..48] != id.to_be_bytes()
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
        self.redirects.insert((i, dst), (p.src, token));
        c.schedule_timer(
            Duration::from_secs(600),
            DeviceTimerId::new(REDIRECT_EXPIRE, token),
        );
        c.log(
            LogKind::Info,
            Some(i),
            format!("IPv6 redirect installed for {dst} via on-link neighbor"),
        );
    }
}
