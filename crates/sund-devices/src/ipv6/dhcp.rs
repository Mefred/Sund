//! Direct stateful DHCPv6 on one Ethernet /64. Allocation is deterministic.
//! Router advertisements independently maintain the default router.
use super::*;
use sund_packet::dhcp6::{Kind, Message};
pub const RETRY: u16 = 17;
pub const RENEW: u16 = 18;
pub const REBIND: u16 = 19;
pub const ROUTER_EXPIRE: u16 = 20;
const SERVERS: Ip = Ip::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
const GROUP: MacAddr = MacAddr([51, 51, 0, 1, 0, 2]);

#[derive(Clone, Debug)]
struct Lease {
    addr: Ip,
    until: Duration,
    bound: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Pool {
    pub name: String,
    pub network: Option<Prefix>,
    pub interface: Option<u16>,
    leases: BTreeMap<(MacAddr, u32), Lease>,
    declined: BTreeMap<Ip, Duration>,
}
impl Pool {
    pub fn configure(&mut self, prefix: Prefix) {
        if self.network != Some(prefix) {
            self.network = Some(prefix);
            self.leases.clear();
            self.declined.clear();
        }
    }
    pub fn bindings(&self, now: Duration) -> impl Iterator<Item = (MacAddr, Ip, Duration)> + '_ {
        self.leases
            .iter()
            .filter(move |(_, l)| l.bound && l.until > now)
            .map(move |(&(m, _), l)| (m, l.addr, l.until - now))
    }
    fn respond(
        &mut self,
        mut m: Message,
        server: MacAddr,
        local: Prefix,
        now: Duration,
    ) -> Option<Message> {
        if self.network != Some(local.network()) || m.server.is_some_and(|id| id != server) {
            return None;
        }
        self.leases
            .retain(|_, l| l.until > now && l.addr != local.0);
        self.declined.retain(|_, until| *until > now);
        let key = (m.client, m.iaid);
        if m.kind == Kind::Decline {
            if self
                .leases
                .get(&key)
                .is_some_and(|l| l.bound && Some(l.addr) == m.address)
            {
                let l = self.leases.remove(&key)?;
                self.declined.insert(l.addr, now + Duration::from_secs(600));
            }
            return None;
        }
        if m.kind == Kind::Solicit && !self.leases.contains_key(&key) {
            let busy: std::collections::BTreeSet<_> =
                self.leases.values().map(|l| l.addr).collect();
            let addr = (0x100..0x500u128)
                .map(|i| Ip::from(u128::from(local.network().0) | i))
                .find(|a| *a != local.0 && !busy.contains(a) && !self.declined.contains_key(a))?;
            self.leases.insert(
                key,
                Lease {
                    addr,
                    until: now + Duration::from_secs(30),
                    bound: false,
                },
            );
        }
        let lease = self.leases.get_mut(&key)?;
        match m.kind {
            Kind::Solicit => m.kind = Kind::Advertise,
            Kind::Request | Kind::Renew | Kind::Rebind
                if m.address == Some(lease.addr) && (m.kind == Kind::Request || lease.bound) =>
            {
                lease.bound = true;
                lease.until = now + Duration::from_secs(120);
                m.kind = Kind::Reply;
            }
            _ => return None,
        }
        m.address = Some(lease.addr);
        m.server = Some(server);
        m.t1 = 60;
        m.t2 = 96;
        m.preferred = 100;
        m.valid = 120;
        Some(m)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Client {
    tx: Option<Message>,
    retry: u32,
    attempts: u8,
    pub binding: Option<(Ip, MacAddr, Duration)>,
    router: Option<(Ip, MacAddr, Prefix, u32)>,
}
impl V6 {
    pub fn dhcp_start(&mut self, c: &mut NetCtx) {
        self.autoconfigure(c);
        self.client = Some(Client::default());
        self.begin(c, Kind::Solicit, None, None);
    }
    fn begin(&mut self, c: &mut NetCtx, kind: Kind, address: Option<Ip>, server: Option<MacAddr>) {
        let token = self.next_id();
        let client = self.client.as_mut().unwrap();
        client.tx = Some(Message {
            kind,
            xid: token & 0xffffff,
            client: MacAddr([0; 6]),
            server,
            iaid: 1,
            address,
            t1: 0,
            t2: 0,
            preferred: 0,
            valid: 0,
        });
        client.attempts = 0;
        client.retry = token;
        c.schedule_timer(Duration::ZERO, DeviceTimerId::new(RETRY, token));
    }
    pub(super) fn dhcp_timer(&mut self, s: &mut IpStack, c: &mut NetCtx, t: DeviceTimerId) {
        let Some(client) = self.client.as_mut() else {
            return;
        };
        match t.kind {
            RETRY if t.aux == client.retry => {
                let Some(mut tx) = client.tx else { return };
                // Leave the final Request transaction live for its full
                // timeout, including replies already in flight.
                if tx.kind == Kind::Request && client.attempts >= 5 {
                    self.begin(c, Kind::Solicit, None, None);
                    return;
                }
                let Some(port) = s.interface(0) else { return };
                tx.client = port.mac;
                if s.operational(0) {
                    Self::emit(s, c, 0, GROUP, tx.packet(link_local(tx.client), SERVERS));
                }
                if tx.kind == Kind::Decline {
                    self.begin(c, Kind::Solicit, None, None);
                    return;
                }
                client.attempts = client.attempts.saturating_add(1);
                let delay = 1u64 << (client.attempts - 1).min(5);
                c.schedule_timer(Duration::from_secs(delay), t);
            }
            RENEW | REBIND if t.aux == self.lease => {
                if let Some((addr, server, _)) = client.binding {
                    if t.kind == RENEW {
                        self.begin(c, Kind::Renew, Some(addr), Some(server));
                    } else {
                        self.begin(c, Kind::Rebind, Some(addr), None);
                    }
                }
            }
            ROUTER_EXPIRE if client.router.is_some_and(|r| r.3 == t.aux) => {
                client.router = None;
                self.routes.remove(&Prefix(Ip::UNSPECIFIED, 0));
                self.restart(c, 0);
            }
            _ => {}
        }
    }
    pub(super) fn dhcp_rx(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        i: u16,
        f: &Frame,
        p: &Packet,
        m: Message,
    ) {
        let mac = s.interface(i).unwrap().mac;
        let now = c.now().as_duration();
        if p.src != link_local(f.src) {
            return;
        }
        if !m.kind.response() {
            if p.dst != SERVERS || f.dst != GROUP || m.client != f.src {
                return;
            }
            let Some(pool) = self.pool.as_mut().filter(|pool| pool.interface == Some(i)) else {
                return;
            };
            let Some(&local) = self.addresses.get(&i) else {
                return;
            };
            if let Some(reply) = pool.respond(m, mac, local, now) {
                Self::emit(s, c, i, f.src, reply.packet(link_local(mac), p.src));
            }
            return;
        }
        if i != 0
            || p.dst != link_local(mac)
            || f.dst != mac
            || m.client != mac
            || m.server != Some(f.src)
        {
            return;
        }
        let Some(tx) = self.client.as_ref().and_then(|cl| cl.tx) else {
            return;
        };
        if tx.xid != m.xid || tx.iaid != m.iaid || tx.server.is_some_and(|a| a != f.src) {
            return;
        }
        if tx.kind == Kind::Solicit && m.kind == Kind::Advertise {
            self.begin(c, Kind::Request, m.address, m.server);
        } else if matches!(tx.kind, Kind::Request | Kind::Renew | Kind::Rebind)
            && m.kind == Kind::Reply
            && tx.address == m.address
        {
            let addr = m.address.unwrap();
            let cl = self.client.as_mut().unwrap();
            cl.tx = None;
            cl.binding = Some((addr, f.src, now + Duration::from_secs(m.valid.into())));
            self.lease = self.next_id();
            for (kind, seconds) in [(RENEW, m.t1), (REBIND, m.t2), (EXPIRE, m.valid)] {
                c.schedule_timer(
                    Duration::from_secs(seconds.into()),
                    DeviceTimerId::new(kind, self.lease),
                );
            }
            self.probe_candidate(
                s,
                c,
                Candidate {
                    addr,
                    router: p.src,
                    mac: f.src,
                },
            );
        }
    }
    pub(super) fn decline(&mut self, c: &mut NetCtx) {
        if let Some((addr, server, _)) = self.client.as_mut().and_then(|cl| cl.binding.take()) {
            self.begin(c, Kind::Decline, Some(addr), Some(server));
        }
    }
    pub(super) fn learn_router(
        &mut self,
        s: &mut IpStack,
        c: &mut NetCtx,
        router: Ip,
        mac: MacAddr,
        network: Prefix,
        lifetime: u16,
    ) {
        let id = self.next_id();
        self.client.as_mut().unwrap().router = Some((router, mac, network, id));
        self.install_router(s, c);
        c.schedule_timer(
            Duration::from_secs(lifetime.into()),
            DeviceTimerId::new(ROUTER_EXPIRE, id),
        );
        self.restart(c, (u64::from(lifetime) / 2).max(1));
    }
    pub(super) fn install_router(&mut self, s: &mut IpStack, c: &mut NetCtx) {
        self.routes.remove(&Prefix(Ip::UNSPECIFIED, 0));
        if let Some((router, mac, prefix, _)) = self.client.as_ref().and_then(|cl| cl.router)
            && self
                .addresses
                .get(&0)
                .is_some_and(|a| a.network() == prefix)
        {
            self.routes.insert(Prefix(Ip::UNSPECIFIED, 0), router);
            self.learn(s, c, (0, router), mac);
        }
    }
}
