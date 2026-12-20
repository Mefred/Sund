//! Per-address SLAAC DAD, preferred and valid lifetime timers.
use super::*;

pub const AUTOCHECK: u16 = 30;
const DEPRECATE: u16 = 31;
pub const INVALIDATE: u16 = 32;
#[derive(Clone, Debug)]
pub(super) struct Lease {
    token: u32,
    pub(super) tentative: bool,
    pub(super) deprecated: bool,
    until: Duration,
}

impl V6 {
    pub(super) fn learn_prefix(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        prefix: Prefix,
        valid: u32,
        preferred: u32,
    ) {
        let addr = Ip::from(u128::from(prefix.0) | eui64(s.interface(0).unwrap().mac));
        let now = c.now().as_duration();
        let mut lifetime = Duration::from_secs(valid.into());
        let new = match self.slaac.get(&addr) {
            None => {
                if valid == 0 || self.slaac.len() >= 32 || self.duplicate == Some(addr) {
                    return;
                }
                true
            }
            Some(old) => {
                if old.tentative {
                    return;
                }
                // RFC 4862 5.5.3(e) guards against shortened, unauthenticated lifetimes.
                let remaining = old.until.saturating_sub(now);
                let floor = Duration::from_secs(7200);
                if lifetime <= floor && lifetime <= remaining {
                    lifetime = remaining.min(floor)
                }
                false
            }
        };
        let token = self.next_id();
        self.slaac.insert(
            addr,
            Lease {
                token,
                tentative: new,
                deprecated: preferred == 0,
                until: now + lifetime,
            },
        );
        c.schedule_timer(lifetime, DeviceTimerId::new(INVALIDATE, token));
        if preferred != 0 {
            c.schedule_timer(
                Duration::from_secs(preferred.into()),
                DeviceTimerId::new(DEPRECATE, token),
            );
        }
        if new {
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
            c.schedule_timer(Duration::from_secs(1), DeviceTimerId::new(AUTOCHECK, token));
            c.log(LogKind::Info, Some(0), format!("SLAAC tentative {addr}"));
        }
    }
    pub(super) fn slaac_timer(&mut self, s: &mut IpStack, c: &mut NetCtx, t: DeviceTimerId) {
        let Some((&addr, lease)) = self.slaac.iter_mut().find(|(_, l)| l.token == t.aux) else {
            return;
        };
        match t.kind {
            AUTOCHECK if lease.tentative => {
                if !s.operational(0) || c.link_on_port(0).is_none() {
                    self.slaac.remove(&addr);
                    self.restart(c, 4);
                    return;
                }
                lease.tentative = false;
                self.add(0, Prefix(addr, 64));
                self.install_router(s, c);
                c.log(LogKind::Info, Some(0), format!("SLAAC assigned {addr}/64"));
            }
            DEPRECATE => lease.deprecated = true,
            INVALIDATE => {
                self.slaac.remove(&addr);
                let _ = self.remove(0, Prefix(addr, 64));
                self.install_router(s, c);
                if self.slaac.is_empty() {
                    self.restart(c, 0)
                }
                c.log(
                    LogKind::Info,
                    Some(0),
                    format!("SLAAC lifetime expired {addr}"),
                );
            }
            _ => {}
        }
    }
    pub(super) fn process_ra(&mut self, s: &mut IpStack, c: &mut NetCtx, p: &Packet, f: &Frame) {
        let router = u16::from_be_bytes([p.data[6], p.data[7]]);
        let mut options = &p.data[16..];
        let mut prefixes = BTreeMap::new();
        while !options.is_empty() {
            let Some(&units) = options.get(1) else { return };
            let n = usize::from(units) * 8;
            if n == 0 || n > options.len() {
                return;
            }
            let opt = &options[..n];
            if opt[0] == 1 && (n != 8 || opt[2..] != f.src.0) {
                return;
            }
            if opt[0] == 3 && n == 32 && opt[2] == 64 && opt[3] & 192 == 192 {
                let valid = u32::from_be_bytes(opt[4..8].try_into().unwrap());
                let preferred = u32::from_be_bytes(opt[8..12].try_into().unwrap());
                let prefix =
                    Prefix(Ip::from(<[u8; 16]>::try_from(&opt[16..32]).unwrap()), 64).network();
                if !prefix.0.is_multicast()
                    && !prefix.0.is_unicast_link_local()
                    && !prefix.0.is_unspecified()
                    && preferred <= valid
                    && prefixes.len() < 32
                {
                    prefixes.insert(prefix, (valid, preferred));
                }
            }
            options = &options[n..];
        }
        self.learn_router(
            s,
            c,
            p.src,
            f.src,
            prefixes.keys().copied().collect(),
            router,
        );
        let mut refresh = if router == 0 { 120 } else { u32::from(router) };
        for (prefix, (valid, preferred)) in prefixes {
            if self.client.is_none() {
                self.learn_prefix(s, c, prefix, valid, preferred);
                if preferred > 0 {
                    refresh = refresh.min(preferred)
                }
            }
        }
        self.restart(c, (u64::from(refresh) / 2).max(1));
    }
}
