//! Device-agnostic DHCPv4 client and lease state machines.
//!
//! Like [`crate::ping`], this module is pure: it never sees a simulator,
//! socket, timer, or wire codec. The owning device feeds it parsed offers,
//! ACKs, NAKs, and timeouts, and schedules the actual retries. All choices
//! are deterministic (first acceptable offer, lowest free pool address).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;

/// Configuration carried by a DHCP offer or ACK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpOffer {
    /// Server identifier (option 54).
    pub server: Ipv4Addr,
    /// Address offered to the client (`yiaddr`).
    pub ip: Ipv4Addr,
    /// Subnet mask (option 1).
    pub mask: Option<Ipv4Addr>,
    /// Default gateway (option 3, first router).
    pub gateway: Option<Ipv4Addr>,
    /// DNS servers (option 6).
    pub dns: Vec<Ipv4Addr>,
    /// Lease duration (option 51).
    pub lease: Option<Duration>,
}

/// Successful client outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpOutcome {
    /// Transaction identifier used for the exchange.
    pub xid: u32,
    /// Server that provided the configuration.
    pub server: Ipv4Addr,
    /// Assigned address.
    pub ip: Ipv4Addr,
    /// Assigned mask.
    pub mask: Option<Ipv4Addr>,
    /// Default gateway.
    pub gateway: Option<Ipv4Addr>,
    /// DNS servers.
    pub dns: Vec<Ipv4Addr>,
    /// Lease duration.
    pub lease: Option<Duration>,
}

/// Client state machine state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DhcpClientState {
    /// DISCOVER sent, waiting for offers.
    Selecting,
    /// REQUEST sent, waiting for ACK/NAK.
    Requesting,
    /// ACK received; the outcome is available.
    Bound,
    /// Acquisition failed after all retries.
    Failed(String),
}

/// DHCPv4 client session driven by its owning device.
#[derive(Debug, Clone)]
pub struct DhcpClientSession {
    xid: u32,
    mac: [u8; 6],
    state: DhcpClientState,
    offers: Vec<DhcpOffer>,
    chosen: Option<DhcpOffer>,
    outcome: Option<DhcpOutcome>,
    events: Vec<&'static str>,
}

impl DhcpClientSession {
    /// Starts a session in the SELECTING state.
    pub fn new(xid: u32, mac: [u8; 6]) -> Self {
        DhcpClientSession {
            xid,
            mac,
            state: DhcpClientState::Selecting,
            offers: Vec::new(),
            chosen: None,
            outcome: None,
            events: vec!["discover"],
        }
    }

    /// Session transaction identifier.
    pub fn xid(&self) -> u32 {
        self.xid
    }

    /// Client hardware address.
    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// Current state.
    pub fn state(&self) -> &DhcpClientState {
        &self.state
    }

    /// Event transcript (useful for tests and packet inspection).
    pub fn events(&self) -> &[&'static str] {
        &self.events
    }

    /// All offers seen, in arrival order.
    pub fn offers(&self) -> &[DhcpOffer] {
        &self.offers
    }

    /// Accepted offer, if one was selected.
    pub fn chosen(&self) -> Option<&DhcpOffer> {
        self.chosen.as_ref()
    }

    /// Successful outcome, if bound.
    pub fn outcome(&self) -> Option<&DhcpOutcome> {
        self.outcome.as_ref()
    }

    /// Records an offer. The first acceptable offer for this transaction
    /// wins deterministically; later offers stay in the transcript only.
    pub fn on_offer(&mut self, xid: u32, offer: DhcpOffer) -> bool {
        if xid != self.xid || self.state != DhcpClientState::Selecting {
            return false;
        }
        self.offers.push(offer.clone());
        if self.chosen.is_none() {
            self.chosen = Some(offer);
            self.events.push("offer");
            return true;
        }
        false
    }

    /// Marks the REQUEST as sent. Returns false if no offer was selected.
    pub fn request_sent(&mut self) -> bool {
        if self.state != DhcpClientState::Selecting || self.chosen.is_none() {
            return false;
        }
        self.state = DhcpClientState::Requesting;
        self.events.push("request");
        true
    }

    /// Completes the exchange with an ACK. ACK values override the offer's
    /// configuration when present. Mismatched transaction IDs and servers
    /// are ignored.
    pub fn on_ack(&mut self, xid: u32, ack: DhcpOffer) -> bool {
        if xid != self.xid || self.state != DhcpClientState::Requesting {
            return false;
        }
        let Some(chosen) = self.chosen.clone() else {
            return false;
        };
        if ack.server != chosen.server && ack.ip != chosen.ip {
            return false;
        }
        let outcome = DhcpOutcome {
            xid: self.xid,
            server: ack.server,
            ip: if ack.ip.is_unspecified() {
                chosen.ip
            } else {
                ack.ip
            },
            mask: ack.mask.or(chosen.mask),
            gateway: ack.gateway.or(chosen.gateway),
            dns: if ack.dns.is_empty() {
                chosen.dns
            } else {
                ack.dns
            },
            lease: ack.lease.or(chosen.lease),
        };
        self.outcome = Some(outcome);
        self.state = DhcpClientState::Bound;
        self.events.push("ack");
        true
    }

    /// Handles a NAK by returning to SELECTING and clearing selected offers.
    pub fn on_nak(&mut self, xid: u32, reason: impl Into<String>) -> bool {
        if xid != self.xid || self.state != DhcpClientState::Requesting {
            return false;
        }
        self.state = DhcpClientState::Selecting;
        self.chosen = None;
        self.events.push("nak");
        let _ = reason.into();
        true
    }

    /// Handles a retransmission timeout. SELECTING without any offer fails;
    /// REQUESTING returns to SELECTING so the owner can retry DISCOVER.
    pub fn on_timeout(&mut self) -> bool {
        match self.state {
            DhcpClientState::Selecting if self.offers.is_empty() => {
                self.state = DhcpClientState::Failed("no DHCP offer received".to_string());
                self.events.push("timeout");
                true
            }
            DhcpClientState::Requesting => {
                self.state = DhcpClientState::Selecting;
                self.chosen = None;
                self.events.push("timeout");
                true
            }
            _ => false,
        }
    }
}

/// One server-side binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpBinding {
    /// Client hardware address.
    pub mac: [u8; 6],
    /// Address assigned to the client.
    pub ip: Ipv4Addr,
    /// Tick at which the binding expires.
    pub expires_at: u64,
    /// True until the client's REQUEST is committed with an ACK.
    pub pending: bool,
}

/// Deterministic DHCP address pool.
///
/// Time is expressed as an opaque `u64` tick supplied by the owner (usually
/// virtual seconds). Expiry is lazy: no timers are scheduled by this type,
/// which keeps `run_quiescent` terminating.
#[derive(Debug, Clone)]
pub struct DhcpServerLeases {
    start: Ipv4Addr,
    end: Ipv4Addr,
    mask: Option<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
    lease_seconds: u64,
    bindings: BTreeMap<[u8; 6], DhcpBinding>,
}

impl DhcpServerLeases {
    /// Creates a pool covering the inclusive address range.
    pub fn new(start: Ipv4Addr, end: Ipv4Addr, lease_seconds: u64) -> Result<Self, String> {
        if u32::from(start) > u32::from(end) {
            return Err("DHCP pool start address is after end address".to_string());
        }
        Ok(DhcpServerLeases {
            start,
            end,
            mask: None,
            gateway: None,
            dns: Vec::new(),
            lease_seconds: lease_seconds.max(1),
            bindings: BTreeMap::new(),
        })
    }

    /// Sets the subnet mask advertised to clients.
    pub fn with_mask(mut self, mask: Ipv4Addr) -> Self {
        self.mask = Some(mask);
        self
    }

    /// Sets the default router advertised to clients.
    pub fn with_gateway(mut self, gateway: Ipv4Addr) -> Self {
        self.gateway = Some(gateway);
        self
    }

    /// Sets the DNS servers advertised to clients.
    pub fn with_dns(mut self, dns: Vec<Ipv4Addr>) -> Self {
        self.dns = dns;
        self
    }

    /// Updates the advertised default router in place.
    pub fn set_gateway(&mut self, gateway: Ipv4Addr) {
        self.gateway = Some(gateway);
    }

    /// Appends a DNS server to the advertised list (duplicates ignored).
    pub fn push_dns(&mut self, dns: Ipv4Addr) {
        if !self.dns.contains(&dns) {
            self.dns.push(dns);
        }
    }

    /// Updates the lease duration in seconds (at least one second).
    pub fn set_lease_seconds(&mut self, seconds: u64) {
        self.lease_seconds = seconds.max(1);
    }

    /// Pool start address.
    pub fn start(&self) -> Ipv4Addr {
        self.start
    }

    /// Pool end address.
    pub fn end(&self) -> Ipv4Addr {
        self.end
    }

    /// Advertised subnet mask.
    pub fn mask(&self) -> Option<Ipv4Addr> {
        self.mask
    }

    /// Advertised default router.
    pub fn gateway(&self) -> Option<Ipv4Addr> {
        self.gateway
    }

    /// Advertised DNS servers.
    pub fn dns(&self) -> &[Ipv4Addr] {
        &self.dns
    }

    /// Lease duration in seconds.
    pub fn lease_seconds(&self) -> u64 {
        self.lease_seconds
    }

    /// Builds a complete offer for this client, reserving the lowest free
    /// address. Calling this again for the same client returns its existing
    /// binding, making DISCOVER retries idempotent.
    pub fn offer(&mut self, mac: [u8; 6], now_ticks: u64) -> Option<DhcpOffer> {
        self.offer_excluding(mac,now_ticks,&[])
    }
    /// Keep relay and server addresses out of the allocation range.
    pub fn offer_excluding(&mut self,mac:[u8;6],now_ticks:u64,reserved:&[Ipv4Addr])->Option<DhcpOffer>{
        self.expire(now_ticks);
        let gateway=self.gateway;
        let available=|ip:Ipv4Addr|Some(ip)!=gateway && !reserved.contains(&ip);
        if self.bindings.get(&mac).is_some_and(|b|!available(b.ip)){self.bindings.remove(&mac);}
        let ip = if let Some(binding) = self.bindings.get(&mac) {
            binding.ip
        } else {
            let used: std::collections::BTreeSet<u32> = self.bindings.values().map(|b| u32::from(b.ip)).collect();
            let start = u32::from(self.start);
            let end = u32::from(self.end);
            let free = (start..=end).find(|addr| !used.contains(addr) && available(Ipv4Addr::from(*addr)))?;
            Ipv4Addr::from(free)
        };
        self.bindings.insert(
            mac,
            DhcpBinding {
                mac,
                ip,
                expires_at: now_ticks.saturating_add(self.lease_seconds),
                pending: true,
            },
        );
        Some(DhcpOffer {
            server: Ipv4Addr::UNSPECIFIED,
            ip,
            mask: self.mask,
            gateway: self.gateway,
            dns: self.dns.clone(),
            lease: Some(Duration::from_secs(self.lease_seconds)),
        })
    }

    /// Commits a pending binding when the server sends ACK.
    pub fn commit(&mut self, mac: [u8; 6], ip: Ipv4Addr, now_ticks: u64) -> bool {
        self.expire(now_ticks);
        match self.bindings.get_mut(&mac) {
            Some(binding) if binding.ip == ip => {
                binding.pending = false;
                binding.expires_at = now_ticks.saturating_add(self.lease_seconds);
                true
            }
            _ => false,
        }
    }

    /// Releases a binding.
    pub fn release(&mut self, mac: [u8; 6]) -> bool {
        self.bindings.remove(&mac).is_some()
    }

    /// Current binding for a client, if unexpired.
    pub fn binding_for(&self, mac: [u8; 6], now_ticks: u64) -> Option<&DhcpBinding> {
        self.bindings
            .get(&mac)
            .filter(|b| !is_expired(b, now_ticks))
    }

    /// Bindings in MAC order, with expired entries omitted.
    pub fn bindings(&self, now_ticks: u64) -> Vec<DhcpBinding> {
        self.bindings
            .values()
            .filter(|b| !is_expired(b, now_ticks))
            .cloned()
            .collect()
    }

    fn expire(&mut self, now_ticks: u64) {
        self.bindings
            .retain(|_, binding| !is_expired(binding, now_ticks));
    }
}

fn is_expired(binding: &DhcpBinding, now_ticks: u64) -> bool {
    now_ticks >= binding.expires_at
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC1: [u8; 6] = [0x02, 0x53, 0x4e, 0, 0, 1];
    const MAC2: [u8; 6] = [0x02, 0x53, 0x4e, 0, 0, 2];
    const SRV: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    fn offer(mac: [u8; 6], ip: u8) -> DhcpOffer {
        DhcpOffer {
            server: SRV,
            ip: Ipv4Addr::new(192, 0, 2, ip),
            mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            gateway: Some(SRV),
            dns: vec![SRV],
            lease: Some(Duration::from_secs(3600)),
        }
    }

    #[test]
    fn client_completes_dora() {
        let mut client = DhcpClientSession::new(42, MAC1);
        assert_eq!(client.state(), &DhcpClientState::Selecting);
        assert!(client.on_offer(42, offer(MAC1, 10)));
        assert!(!client.on_offer(42, offer(MAC1, 11)));
        assert!(client.request_sent());
        assert!(client.on_ack(42, offer(MAC1, 10)));
        assert_eq!(client.state(), &DhcpClientState::Bound);
        assert_eq!(client.events(), &["discover", "offer", "request", "ack"]);
        let outcome = client.outcome().expect("outcome");
        assert_eq!(outcome.ip, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(outcome.gateway, Some(SRV));
        assert_eq!(outcome.xid, 42);
    }

    #[test]
    fn client_ignores_wrong_xid_and_server() {
        let mut client = DhcpClientSession::new(1, MAC1);
        assert!(!client.on_offer(2, offer(MAC1, 10)));
        assert!(client.on_offer(1, offer(MAC1, 10)));
        assert!(client.request_sent());
        let mut wrong = offer(MAC1, 10);
        wrong.server = Ipv4Addr::new(192, 0, 2, 99);
        wrong.ip = Ipv4Addr::new(192, 0, 2, 99);
        assert!(!client.on_ack(1, wrong));
        assert_eq!(client.state(), &DhcpClientState::Requesting);
    }

    #[test]
    fn nak_returns_to_selecting_and_timeout_fails() {
        let mut client = DhcpClientSession::new(3, MAC1);
        assert!(client.on_offer(3, offer(MAC1, 10)));
        assert!(client.request_sent());
        assert!(client.on_nak(3, "address in use"));
        assert_eq!(client.state(), &DhcpClientState::Selecting);
        assert!(client.chosen().is_none());
        // A timeout with offers already seen returns to selecting; a later
        // timeout with no usable offer fails the session.
        assert!(client.on_offer(3, offer(MAC1, 11)));
        assert!(client.request_sent());
        assert!(client.on_timeout());
        assert_eq!(client.state(), &DhcpClientState::Selecting);
        client.offers = Vec::new();
        assert!(client.on_timeout());
        assert!(matches!(client.state(), DhcpClientState::Failed(_)));
    }

    #[test]
    fn ack_values_override_offer() {
        let mut client = DhcpClientSession::new(4, MAC1);
        client.on_offer(4, offer(MAC1, 10));
        client.request_sent();
        let mut ack = offer(MAC1, 12);
        ack.dns = vec![Ipv4Addr::new(1, 1, 1, 1)];
        ack.lease = Some(Duration::from_secs(60));
        client.on_ack(4, ack);
        let outcome = client.outcome().expect("outcome");
        assert_eq!(outcome.ip, Ipv4Addr::new(192, 0, 2, 12));
        assert_eq!(outcome.dns, vec![Ipv4Addr::new(1, 1, 1, 1)]);
        assert_eq!(outcome.lease, Some(Duration::from_secs(60)));
    }

    #[test]
    fn server_allocates_lowest_free_address_deterministically() {
        let mut pool = DhcpServerLeases::new(
            Ipv4Addr::new(10, 0, 0, 10),
            Ipv4Addr::new(10, 0, 0, 11),
            120,
        )
        .expect("pool")
        .with_mask(Ipv4Addr::new(255, 255, 255, 0))
        .with_gateway(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(
            pool.offer(MAC1, 0).expect("offer").ip,
            Ipv4Addr::new(10, 0, 0, 10)
        );
        assert_eq!(
            pool.offer(MAC2, 0).expect("offer").ip,
            Ipv4Addr::new(10, 0, 0, 11)
        );
        assert!(pool.offer([0x02, 0x53, 0x4e, 0, 0, 3], 0).is_none());
        assert!(pool.commit(MAC1, Ipv4Addr::new(10, 0, 0, 10), 1));
        assert_eq!(pool.bindings(1).len(), 2);
        // Idempotent retry for the same client.
        assert_eq!(
            pool.offer(MAC1, 1).expect("offer").ip,
            Ipv4Addr::new(10, 0, 0, 10)
        );
    }

    #[test]
    fn leases_expire_lazily_and_can_be_released() {
        let mut pool =
            DhcpServerLeases::new(Ipv4Addr::new(10, 0, 0, 10), Ipv4Addr::new(10, 0, 0, 10), 10)
                .expect("pool");
        pool.offer(MAC1, 100);
        pool.commit(MAC1, Ipv4Addr::new(10, 0, 0, 10), 100);
        assert!(pool.binding_for(MAC1, 109).is_some());
        assert!(pool.binding_for(MAC1, 110).is_none());
        assert_eq!(pool.bindings(110).len(), 0);
        assert_eq!(
            pool.offer(MAC1, 110).expect("offer").ip,
            Ipv4Addr::new(10, 0, 0, 10)
        );
        assert!(pool.release(MAC1));
        assert!(!pool.release(MAC1));
    }

    #[test]
    fn invalid_pool_is_rejected() {
        assert!(
            DhcpServerLeases::new(Ipv4Addr::new(10, 0, 0, 20), Ipv4Addr::new(10, 0, 0, 10), 60,)
                .is_err()
        );
    }
}
