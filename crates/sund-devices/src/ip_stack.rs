//! The shared IPv4 kernel: interfaces, ARP, routing, forwarding, ICMP.
//!
//! This module implements the Layer-3 behavior of hosts and routers as one
//! kernel parameterized by `forwarding`. Everything communicates with the
//! simulation exclusively through [`NetCtx`](sund_sim::NetCtx).
//!
//! Behavior notes (documented deviations and choices):
//!
//! * ARP entries age out lazily after [`ARP_TIMEOUT`] of virtual time and
//!   requests are retransmitted up to [`ARP_MAX_RETRIES`] times.
//! * While an ARP resolution is in progress, up to
//!   [`ARP_PENDING_QUEUE_LEN`] outgoing datagrams per next hop are held
//!   (the Cisco "adjacency in progress" hold queue), then dropped.
//! * Fragmentation is not performed; datagrams larger than the egress
//!   link MTU are dropped with a logged reason.
//! * ICMP errors quote the IP header plus 8 bytes of the original
//!   datagram, per RFC 792.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use sund_core::SimTime;
use sund_packet::MacAddr;
use sund_packet::arp::ArpPacket;
use sund_packet::dhcp::{
    DHCP_CLIENT_PORT, DHCP_SERVER_PORT, DhcpMessage, DhcpOption, MessageType, Op,
};
use sund_packet::dns::{CLASS_IN, DNS_PORT, DnsMessage, DnsRecord, TYPE_A};
use sund_packet::ethernet::{EtherType, Frame};
use sund_packet::icmp::{
    CODE_HOST_UNREACHABLE, CODE_NET_UNREACHABLE, CODE_PORT_UNREACHABLE, CODE_TTL_EXPIRED, Icmpv4,
    TYPE_DEST_UNREACHABLE, TYPE_ECHO_REPLY, TYPE_TIME_EXCEEDED,
};
use sund_packet::ipv4::{Ipv4Packet, Ipv4Protocol};
use sund_packet::mac::BROADCAST;
use sund_packet::udp::UdpDatagram;
pub use sund_protocols::dhcp::{
    DhcpClientSession, DhcpClientState, DhcpOffer, DhcpOutcome, DhcpServerLeases,
};
use sund_protocols::dns::{DnsQuerySession, DnsQueryState, DnsZone};
use sund_protocols::ping::{PingConfig, PingOutcome, PingSession};
use sund_sim::NetCtx;

/// How long an ARP entry stays valid without refresh.
pub const ARP_TIMEOUT: Duration = Duration::from_secs(300);
/// Retransmissions of an unanswered ARP request.
pub const ARP_MAX_RETRIES: u32 = 2;
/// Seconds between ARP request retransmissions.
pub const ARP_RETRANSMIT_INTERVAL: Duration = Duration::from_secs(1);
/// Datagrams held per next hop while ARP resolves.
pub const ARP_PENDING_QUEUE_LEN: usize = 8;
/// Default TTL for locally originated datagrams.
pub const DEFAULT_TTL: u8 = 255;
/// Host TTL (PCs commonly use 128; routers 255). PCs use this.
pub const HOST_TTL: u8 = 128;
/// Virtual time between DHCP client retries/timeout checks.
pub const DHCP_TIMEOUT_INTERVAL: Duration = Duration::from_secs(2);
/// Number of DISCOVER retries before a DHCP client gives up.
pub const DHCP_MAX_RETRIES: u8 = 2;
/// Virtual time allowed for a DNS answer.
pub const DNS_TIMEOUT_INTERVAL: Duration = Duration::from_secs(2);

/// Device timer kinds used by [`IpStack`]. Allocated from the shared
/// device timer space (see `sund-devices` docs).
pub mod timers {
    use std::net::Ipv4Addr;

    use sund_sim::device::DeviceTimerId;

    /// Retransmit an ARP request; aux = destination IPv4 as u32.
    pub const ARP_RETRANSMIT: u16 = 1;
    /// Send the next ping probe; aux = ping session id.
    pub const PING_SEND: u16 = 2;
    /// Check ping timeouts; aux = ping session id.
    pub const PING_TIMEOUT: u16 = 3;
    /// DHCP client retry/timeout; aux = DHCP transaction id.
    pub const DHCP_TIMEOUT: u16 = 7;
    /// DNS query timeout; aux = DNS transaction id.
    pub const DNS_TIMEOUT: u16 = 8;

    /// Packs a timer id.
    pub const fn id(kind: u16, aux: u32) -> DeviceTimerId {
        DeviceTimerId::new(kind, aux)
    }

    /// Packs an IPv4 address into a timer aux value.
    pub fn ip_aux(ip: Ipv4Addr) -> u32 {
        u32::from_be_bytes(ip.octets())
    }

    /// Unpacks a timer aux value into an IPv4 address.
    pub fn ip_from_aux(aux: u32) -> Ipv4Addr {
        Ipv4Addr::from(aux.to_be_bytes())
    }
}

/// Per-port traffic counters, shown by `show interfaces`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortCounters {
    /// Frames received.
    pub packets_in: u64,
    /// Bytes received.
    pub bytes_in: u64,
    /// Frames transmitted.
    pub packets_out: u64,
    /// Bytes transmitted.
    pub bytes_out: u64,
}

/// One IP interface: a port with (optional) L3 configuration.
#[derive(Clone, Debug)]
pub struct IpInterface {
    /// Port index this interface binds to.
    pub port: u16,
    /// Interface name in IOS form.
    pub name: String,
    /// Interface MAC address.
    pub mac: MacAddr,
    /// IPv4 address, if configured.
    pub ip: Option<Ipv4Addr>,
    /// Subnet mask, if configured.
    pub mask: Option<Ipv4Addr>,
    /// Administrative state (`no shutdown` / `shutdown`).
    pub admin_up: bool,
    /// Configured bandwidth in bits per second.
    pub bandwidth_bps: u64,
    /// Description string.
    pub description: String,
    /// Traffic counters.
    pub counters: PortCounters,
}

impl IpInterface {
    /// `true` when the interface has an address and is administratively up.
    pub fn is_usable(&self) -> bool {
        self.admin_up && self.ip.is_some() && self.mask.is_some()
    }

    /// The network this interface is on, if configured.
    pub fn network(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        match (self.ip, self.mask) {
            (Some(ip), Some(mask)) => {
                let (a, b) = (ip.octets(), mask.octets());
                let net = Ipv4Addr::new(a[0] & b[0], a[1] & b[1], a[2] & b[2], a[3] & b[3]);
                Some((net, mask))
            }
            _ => None,
        }
    }

    /// `true` if `ip` is directly on this interface's subnet.
    pub fn on_subnet(&self, ip: Ipv4Addr) -> bool {
        match self.network() {
            Some((net, mask)) => {
                let m = mask.octets();
                let net_o = net.octets();
                let ip_o = ip.octets();
                (0..4).all(|i| ip_o[i] & m[i] == net_o[i] & m[i])
            }
            None => false,
        }
    }

    /// IOS-style status for `show ip interface brief`.
    pub fn brief_status(&self) -> (&'static str, &'static str) {
        match (self.admin_up, self.ip.is_some()) {
            (true, true) => ("up", "up"),
            (true, false) => ("up", "unassigned"),
            (false, _) => ("administratively down", "unassigned"),
        }
    }

    /// Alias used by the CLI rendering code.
    pub fn brief_status_pair(&self) -> (&'static str, &'static str) {
        self.brief_status()
    }
}

/// Why a datagram could not be sent or forwarded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SendError {
    /// No route to the destination.
    NoRoute,
    /// The selected interface has no address or is down.
    InterfaceDown,
    /// The datagram exceeded the egress link MTU and cannot fragment.
    TooLarge,
    /// ARP resolution failed after retries; the datagram was dropped.
    ArpFailed,
}

/// One route in the routing table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// Destination network.
    pub dst: Ipv4Addr,
    /// Destination mask.
    pub mask: Ipv4Addr,
    /// Next hop (`None` = directly connected via the interface).
    pub gateway: Option<Ipv4Addr>,
    /// Egress interface index.
    pub out_iface: u16,
    /// Route origin.
    pub kind: RouteKind,
    /// Administrative distance (connected = 0, static = 1).
    pub distance: u8,
}

impl Route {
    /// `true` if `ip` falls within this route's prefix.
    pub fn matches(&self, ip: Ipv4Addr) -> bool {
        let m = self.mask.octets();
        let d = self.dst.octets();
        let o = ip.octets();
        (0..4).all(|i| o[i] & m[i] == d[i] & m[i])
    }

    /// Prefix length implied by the mask.
    pub fn prefix_len(&self) -> u8 {
        self.mask
            .octets()
            .iter()
            .map(|b| b.count_ones() as u8)
            .sum()
    }

    /// Renders IOS style, e.g. `10.0.0.0/8 via 10.0.0.254`.
    pub fn summary(&self) -> String {
        let via = match self.gateway {
            Some(gw) => format!("via {}", gw),
            None => "directly connected".to_string(),
        };
        format!("{}/{}, {}", self.dst, self.prefix_len(), via)
    }
}

/// Route origin.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteKind {
    /// Derived from an interface address.
    Connected,
    /// Configured with `ip route`.
    Static,
    Rip,
    Ospf,
}

/// Static routes configured on the device (connected routes are derived
/// from interfaces on demand).
#[derive(Default, Clone, Debug)]
pub struct StaticRouteTable {
    routes: Vec<Route>,
    pub tracks: std::collections::BTreeMap<u16, u16>,
    bindings: std::collections::BTreeMap<(Ipv4Addr, Ipv4Addr, Option<Ipv4Addr>, u16), u16>,
}

impl StaticRouteTable {
    fn key(r: &Route) -> (Ipv4Addr, Ipv4Addr, Option<Ipv4Addr>, u16) {
        (
            r.dst,
            r.mask,
            r.gateway,
            if r.gateway.is_some() { 0 } else { r.out_iface },
        )
    }
    pub fn track_for(&self, r: &Route) -> Option<u16> {
        self.bindings.get(&Self::key(r)).copied()
    }
    pub fn bind(
        &mut self,
        dst: Ipv4Addr,
        mask: Ipv4Addr,
        gw: Option<Ipv4Addr>,
        port: u16,
        id: u16,
    ) {
        self.bindings.insert((dst, mask, gw, port), id);
    }
    pub fn remove_track(&mut self, id: u16) -> bool {
        if self.bindings.values().any(|&n| n == id) {
            return false;
        }
        self.tracks.remove(&id).is_some()
    }
    /// Adds a static route, replacing an identical (dst, mask, gateway)
    /// entry first.
    pub fn add(&mut self, route: Route) {
        self.bindings.remove(&Self::key(&route));
        self.routes.retain(|r| {
            !(r.dst == route.dst
                && r.mask == route.mask
                && r.gateway == route.gateway
                && (route.gateway.is_some() || r.out_iface == route.out_iface))
        });
        self.routes.push(route);
        self.routes
            .sort_by_key(|r| (std::cmp::Reverse(r.prefix_len()), r.distance));
    }

    /// Removes all static routes covering exactly `dst`/`mask`.
    pub fn remove(&mut self, dst: Ipv4Addr, mask: Ipv4Addr) -> usize {
        let before = self.routes.len();
        self.bindings
            .retain(|&(d, m, _, _), _| d != dst || m != mask);
        self.routes.retain(|r| !(r.dst == dst && r.mask == mask));
        before - self.routes.len()
    }

    /// Removes a specific route.
    pub fn remove_exact(&mut self, dst: Ipv4Addr, mask: Ipv4Addr, gw: Option<Ipv4Addr>) -> usize {
        let before = self.routes.len();
        self.bindings
            .retain(|&(d, m, g, _), _| d != dst || m != mask || g != gw);
        self.routes
            .retain(|r| !(r.dst == dst && r.mask == mask && r.gateway == gw));
        before - self.routes.len()
    }

    /// All static routes.
    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// Longest-prefix, lowest-distance match among static routes.
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<&Route> {
        self.routes
            .iter()
            .filter(|r| r.matches(ip))
            .min_by_key(|r| (std::cmp::Reverse(r.prefix_len()), r.distance))
    }
}

/// An ARP cache entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpEntry {
    /// Resolved MAC.
    pub mac: MacAddr,
    /// Port through which the mapping was learned.
    pub port: u16,
    /// Absolute virtual time when the entry expires.
    pub expires: Duration,
    /// Absolute virtual time when the entry was learned.
    pub learned_at: Duration,
    /// `true` for static entries (never expire).
    pub permanent: bool,
}

/// ARP cache with lazy expiry.
#[derive(Default, Clone, Debug)]
pub struct ArpCache {
    entries: HashMap<Ipv4Addr, ArpEntry>,
}

impl ArpCache {
    /// Inserts or refreshes an entry.
    pub fn insert(&mut self, ip: Ipv4Addr, entry: ArpEntry) {
        self.entries.insert(ip, entry);
    }

    /// Looks up an entry, expiring it lazily.
    pub fn get(&mut self, ip: Ipv4Addr, now: SimTime) -> Option<&ArpEntry> {
        if let Some(e) = self.entries.get(&ip) {
            if !e.permanent && now.as_duration() >= e.expires {
                self.entries.remove(&ip);
                return None;
            }
        }
        self.entries.get(&ip)
    }

    /// Immutable access without expiry checks (for `show` commands).
    pub fn peek(&self, ip: Ipv4Addr) -> Option<&ArpEntry> {
        self.entries.get(&ip)
    }

    /// Removes an entry.
    pub fn remove(&mut self, ip: Ipv4Addr) -> bool {
        self.entries.remove(&ip).is_some()
    }

    /// Iterates over entries.
    pub fn iter(&self) -> impl Iterator<Item = (&Ipv4Addr, &ArpEntry)> {
        self.entries.iter()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Datagrams held while ARP resolves a next hop.
#[derive(Default, Clone, Debug)]
struct PendingArp {
    packets: std::collections::VecDeque<PendingPacket>,
    /// Retransmissions sent so far for this next hop.
    retries: u32,
}

#[derive(Clone, Debug)]
struct PendingPacket {
    out_iface: u16,
    encoded: Vec<u8>,
}

/// A DHCP client acquisition in progress.
#[derive(Clone, Debug)]
pub struct DhcpClientRuntime {
    /// Device-agnostic DORA state machine.
    pub session: DhcpClientSession,
    /// Port used to send DISCOVER/REQUEST and receive OFFER/ACK.
    pub port: u16,
    /// DISCOVER retries remaining before acquisition fails.
    pub retries_left: u8,
}

/// Cached A record set. Expiry is in virtual time.
#[derive(Clone, Debug)]
pub struct DnsCacheEntry {
    pub name: String,
    pub server: Ipv4Addr,
    pub addresses: Vec<Ipv4Addr>,
    pub expires: Duration,
}

/// A DNS lookup in progress.
#[derive(Clone, Debug)]
pub struct DnsQueryRuntime {
    /// Device-agnostic query state machine.
    pub session: DnsQuerySession,
    /// Server the query was sent to.
    pub server: Ipv4Addr,
    /// Ephemeral source port used for correlation.
    pub src_port: u16,
}

/// The result of one DHCP acquisition attempt, kept for CLI/headless
/// inspection. Exactly one of `outcome` and `error` is set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpAttemptResult {
    /// Client hardware address that made the request.
    pub mac: [u8; 6],
    /// Successful configuration, if any.
    pub outcome: Option<DhcpOutcome>,
    /// Failure reason, if any.
    pub error: Option<String>,
}

impl DhcpAttemptResult {
    /// Short IOS-style summary line.
    pub fn summary(&self) -> String {
        match (&self.outcome, &self.error) {
            (Some(outcome), _) => format!(
                "DHCP assigned {} mask {} via {} from {}",
                outcome.ip,
                outcome.mask.map_or("?".to_string(), |m| m.to_string()),
                outcome.gateway.map_or("?".to_string(), |g| g.to_string()),
                outcome.server
            ),
            (None, Some(error)) => format!("DHCP failed: {error}"),
            (None, None) => "DHCP ended without a result".to_string(),
        }
    }
}

/// The rendered result of a DNS lookup, kept for CLI/headless inspection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsLookupResult {
    /// Canonical queried name.
    pub name: String,
    /// Addresses from the answer, in wire order.
    pub addresses: Vec<Ipv4Addr>,
    /// True for an authoritative negative answer.
    pub nxdomain: bool,
    /// Failure reason, if any.
    pub error: Option<String>,
}

impl DnsLookupResult {
    /// IOS-style summary line.
    pub fn summary(&self) -> String {
        if let Some(error) = &self.error {
            format!("{}: {}", self.name, error)
        } else if self.nxdomain {
            format!("{}: host not found (NXDOMAIN)", self.name)
        } else {
            let addresses: Vec<String> = self.addresses.iter().map(ToString::to_string).collect();
            format!("{}: {}", self.name, addresses.join(", "))
        }
    }
}

/// Logical routed interface on a single Ethernet parent.
#[derive(Clone, Copy, Debug)]
pub struct Dot1q {
    pub parent: u16,
    pub vlan: Option<u16>,
    pub native: bool,
}

/// The IPv4 kernel.
#[derive(Clone, Debug)]
pub struct IpStack {
    pub v6: Option<Box<crate::ipv6::V6>>,
    pub(crate) bridge_output: Option<Vec<(u16, Frame)>>,
    pub ospf: Option<Box<crate::ospf::Process>>,
    pub(crate) ospf_pending: bool,
    pub rip: Option<Box<crate::rip::Rip>>,
    pub(crate) rip_pending: bool,
    pub(crate) udp_sockets:
        Option<std::collections::BTreeMap<std::net::SocketAddrV4, crate::sockets::Socket>>,
    pub(crate) datagrams: Option<Box<crate::datagram::Datagrams>>,
    pub(crate) tcp: Option<Box<crate::tcp::Tcp>>,
    pub carrier: std::collections::BTreeSet<u16>,
    pub(crate) diagnostics: Option<Box<crate::diagnostics::Diagnostics>>,
    pub nat: Option<Box<crate::nat::Nat>>,
    pub filters: Option<Box<crate::acl::Filters>>,
    /// Device identity.
    pub hostname: String,
    /// `true` for routers (forward datagrams between interfaces).
    pub forwarding: bool,
    /// TTL for locally originated traffic.
    pub origin_ttl: u8,
    /// Interfaces, indexed by port index (sparse slots may be unused).
    pub interfaces: Vec<Option<IpInterface>>,
    pub dot1q: std::collections::BTreeMap<u16, Dot1q>,
    /// ARP cache.
    pub arp: ArpCache,
    /// Static routes.
    pub static_routes: StaticRouteTable,
    /// Pending datagrams per unresolved next hop.
    pending: HashMap<Ipv4Addr, PendingArp>,
    /// Active ping sessions.
    pub ping_sessions: Vec<PingSession>,
    /// Finished ping outcomes (bounded history).
    pub last_ping_outcomes: Vec<(Ipv4Addr, PingOutcome)>,
    /// Active DHCP client acquisitions.
    pub dhcp_sessions: Vec<DhcpClientRuntime>,
    pub helpers: std::collections::BTreeMap<u16, Ipv4Addr>,
    /// Finished DHCP attempts (bounded history).
    pub last_dhcp_results: Vec<DhcpAttemptResult>,
    /// DHCP server pool; `None` means this stack offers no addresses.
    pub dhcp_pool: Option<DhcpServerLeases>,
    /// IOS pool name (cosmetic: one pool per stack in this version).
    pub dhcp_pool_name: Option<String>,
    /// Static authoritative DNS zone served on UDP/53.
    pub dns_zone: DnsZone,
    /// Active DNS client lookups.
    pub dns_queries: Vec<DnsQueryRuntime>,
    /// Positive resolver entries keyed by server and canonical owner, in insertion order.
    pub dns_cache: Vec<DnsCacheEntry>,
    /// Finished DNS lookups (bounded history).
    pub last_dns_results: Vec<DnsLookupResult>,
    /// IP identification counter for outgoing datagrams.
    ident: u16,
    /// Deterministic application transaction id counter.
    app_xid: u16,
}

/// Formats a duration as whole or fractional seconds ("2 s", "0.5 s").
fn format_secs(d: Duration) -> String {
    if d.as_millis() % 1000 == 0 {
        format!("{} seconds", d.as_secs())
    } else {
        format!("{} seconds", d.as_secs_f64())
    }
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn dhcp_reply_from_pool(
    pool: &DhcpServerLeases,
    kind: MessageType,
    xid: u32,
    mac: [u8; 6],
    yiaddr: Ipv4Addr,
    server: Ipv4Addr,
) -> DhcpMessage {
    let mut reply = DhcpMessage::reply(Op::BootReply, kind, xid, mac, yiaddr, server);
    if let Some(mask) = pool.mask() {
        reply.options.push(DhcpOption::SubnetMask(mask));
    }
    if let Some(gateway) = pool.gateway() {
        reply.options.push(DhcpOption::Router(gateway));
    }
    for dns in pool.dns() {
        reply.options.push(DhcpOption::DnsServer(*dns));
    }
    reply
        .options
        .push(DhcpOption::LeaseTime(pool.lease_seconds() as u32));
    reply
}

impl IpStack {
    /// Creates a stack with `num_ports` interface slots (all unset).
    pub fn new(hostname: String, num_ports: u16, forwarding: bool) -> Self {
        IpStack {
            hostname,
            forwarding,
            udp_sockets: None,
            datagrams: None,
            tcp: None,
            carrier: Default::default(),
            diagnostics: None,
            nat: None,
            filters: None,
            origin_ttl: if forwarding { DEFAULT_TTL } else { HOST_TTL },
            dot1q: Default::default(),
            interfaces: (0..num_ports).map(|_| None).collect(),
            arp: ArpCache::default(),
            ospf: None,
            ospf_pending: false,
            rip: None,
            bridge_output: None,
            v6: None,
            rip_pending: false,
            static_routes: StaticRouteTable::default(),
            pending: HashMap::new(),
            ping_sessions: Vec::new(),
            last_ping_outcomes: Vec::new(),
            dhcp_sessions: Vec::new(),
            helpers: Default::default(),
            last_dhcp_results: Vec::new(),
            dhcp_pool: None,
            dhcp_pool_name: None,
            dns_zone: DnsZone::new(),
            dns_queries: Vec::new(),
            dns_cache: Vec::new(),
            last_dns_results: Vec::new(),
            ident: 0,
            app_xid: 0,
        }
    }

    pub fn logical_port(&self, name: &str) -> Option<u16> {
        let want = crate::naming::expand_alias(name);
        self.configured_interfaces()
            .find(|i| i.name.eq_ignore_ascii_case(&want))
            .map(|i| i.port)
    }

    pub fn create_subinterface(&mut self, parent: u16, number: u16) -> Option<u16> {
        if !self.forwarding
            || self.dot1q.contains_key(&parent)
            || number == 0
            || self.dot1q.len() >= 4094
        {
            return None;
        }
        let i = self.interface(parent)?;
        if i.name.starts_with("Serial") {
            return None;
        }
        let name = format!("{}.{number}", i.name);
        if let Some(port) = self.logical_port(&name) {
            return Some(port);
        }
        let port = u16::try_from(self.interfaces.len()).ok()?;
        self.set_interface(IpInterface {
            port,
            name,
            mac: i.mac,
            ip: None,
            mask: None,
            admin_up: true,
            description: String::new(),
            bandwidth_bps: i.bandwidth_bps,
            counters: Default::default(),
        });
        self.dot1q.insert(
            port,
            Dot1q {
                parent,
                vlan: None,
                native: false,
            },
        );
        Some(port)
    }

    pub fn encapsulate(&mut self, port: u16, vlan: u16, native: bool) -> Result<(), &'static str> {
        let parent = self
            .dot1q
            .get(&port)
            .ok_or("Select an Ethernet subinterface")?
            .parent;
        if !(1..=4094).contains(&vlan) {
            return Err("Expected VLAN 1–4094");
        }
        if self.dot1q.iter().any(|(&p, sub)| {
            p != port && sub.parent == parent && (sub.vlan == Some(vlan) || native && sub.native)
        }) {
            return Err("VLAN or native VLAN already assigned on this parent");
        }
        if native && self.interface(parent).is_some_and(|p| p.ip.is_some()) {
            return Err("Parent already has untagged IPv4 configuration");
        }
        self.dot1q.insert(
            port,
            Dot1q {
                parent,
                vlan: Some(vlan),
                native,
            },
        );
        self.arp.entries.retain(|_, entry| entry.port != port);
        Ok(())
    }

    pub fn operational(&self, port: u16) -> bool {
        self.interface(port).is_some_and(|i| i.admin_up)
            && self.dot1q.get(&port).is_none_or(|s| {
                s.vlan.is_some() && self.interface(s.parent).is_some_and(|i| i.admin_up)
            })
    }

    /// Configures interface `port`. Returns the previous configuration.
    pub fn set_interface(&mut self, iface: IpInterface) {
        let port = iface.port as usize;
        if port >= self.interfaces.len() {
            self.interfaces.resize_with(port + 1, || None);
        }
        self.interfaces[port] = Some(iface);
    }

    /// The interface bound to `port`, if any.
    pub fn interface(&self, port: u16) -> Option<&IpInterface> {
        self.interfaces.get(port as usize).and_then(|o| o.as_ref())
    }

    /// Mutable interface access.
    pub fn interface_mut(&mut self, port: u16) -> Option<&mut IpInterface> {
        self.interfaces
            .get_mut(port as usize)
            .and_then(|o| o.as_mut())
    }

    /// Finds the interface whose subnet contains `ip` with an address.
    pub fn interface_for_subnet(&self, ip: Ipv4Addr) -> Option<&IpInterface> {
        self.interfaces
            .iter()
            .flatten()
            .find(|i| self.operational(i.port) && i.is_usable() && i.on_subnet(ip))
    }

    /// Finds an interface by its own address.
    pub fn interface_with_ip(&self, ip: Ipv4Addr) -> Option<&IpInterface> {
        self.interfaces.iter().flatten().find(|i| i.ip == Some(ip))
    }

    /// All configured interfaces (in port order).
    pub fn configured_interfaces(&self) -> impl Iterator<Item = &IpInterface> {
        self.interfaces.iter().flatten()
    }

    /// Full route lookup: connected routes (derived from interfaces) then
    /// static routes, longest prefix first, distance as tie-break.
    pub fn lookup_route(&self, ip: Ipv4Addr) -> Option<Route> {
        self.flow_route(Ipv4Addr::UNSPECIFIED, ip)
    }
    pub fn track_up(&self, id: u16) -> bool {
        self.static_routes
            .tracks
            .get(&id)
            .is_some_and(|&port| self.operational(port) && self.carrier.contains(&port))
    }
    /// Stable per source/destination selection keeps fragments on the same path.
    pub fn flow_route(&self, src: Ipv4Addr, ip: Ipv4Addr) -> Option<Route> {
        let mut best = None;
        let mut alternatives = Vec::new();
        let hash = u32::from(src).wrapping_mul(0x9e3779b1) ^ u32::from(ip);
        let rank = |r: &Route| (std::cmp::Reverse(r.prefix_len()), r.distance);
        for candidate in self
            .connected_routes()
            .chain(self.reachable_statics())
            .chain(self.ospf.iter().flat_map(|p| p.routes(self)))
            .chain(self.rip.iter().flat_map(|p| p.routes(self)))
            .filter(|r| r.matches(ip))
        {
            if best.as_ref().is_none_or(|r| rank(&candidate) < rank(r)) {
                best = Some(candidate);
                alternatives.clear();
            } else if best.as_ref().is_some_and(|r| {
                r.kind == RouteKind::Static
                    && candidate.kind == r.kind
                    && rank(r) == rank(&candidate)
            }) {
                alternatives.push(candidate);
            }
        }
        match hash as usize % (alternatives.len() + 1) {
            0 => best,
            n => Some(alternatives.swap_remove(n - 1)),
        }
    }

    fn connected_routes(&self) -> impl Iterator<Item = Route> + '_ {
        self.configured_interfaces()
            .filter(|i| self.operational(i.port) && i.is_usable())
            .filter_map(|i| {
                let (dst, mask) = i.network()?;
                Some(Route {
                    dst,
                    mask,
                    gateway: None,
                    out_iface: i.port,
                    kind: RouteKind::Connected,
                    distance: 0,
                })
            })
    }

    fn resolve_static(
        &self,
        index: usize,
        visited: &mut Vec<usize>,
        budget: &mut usize,
    ) -> Option<Route> {
        if *budget == 0 || visited.len() >= 16 || visited.contains(&index) {
            return None;
        }
        *budget -= 1;
        let mut route = self.static_routes.routes()[index].clone();
        if self
            .static_routes
            .track_for(&route)
            .is_some_and(|id| !self.track_up(id))
        {
            return None;
        }
        let Some(gw) = route.gateway else {
            return (self.operational(route.out_iface)
                && self.interface(route.out_iface)?.is_usable())
            .then_some(route);
        };
        if self.owns_ip(gw) || gw.is_broadcast() || gw.is_multicast() || gw.is_unspecified() {
            return None;
        }
        let rank = |r: &Route| (std::cmp::Reverse(r.prefix_len()), r.distance);
        let mut via = self
            .connected_routes()
            .chain(self.ospf.iter().flat_map(|p| p.routes(self)))
            .chain(self.rip.iter().flat_map(|p| p.routes(self)))
            .filter(|r| r.matches(gw))
            .min_by_key(rank);
        visited.push(index);
        for (j, r) in self.static_routes.routes().iter().enumerate() {
            if *budget == 0 || via.as_ref().is_some_and(|v| rank(v) <= rank(r)) {
                break;
            }
            if r.mask.is_unspecified() || !r.matches(gw) {
                continue;
            }
            if let Some(resolved) = self.resolve_static(j, visited, budget) {
                via = Some(resolved);
                break;
            }
        }
        visited.pop();
        let hop = via?;
        route.out_iface = hop.out_iface;
        route.gateway = Some(hop.gateway.unwrap_or(gw));
        Some(route)
    }
    fn reachable_statics(&self) -> impl Iterator<Item = Route> + '_ {
        let mut visited = Vec::new();
        (0..self.static_routes.routes().len())
            .filter_map(move |index| self.resolve_static(index, &mut visited, &mut 128))
    }

    /// Active routes, including equally preferred static paths.
    pub fn installed_routes(&self) -> Vec<Route> {
        let mut seen = std::collections::BTreeMap::new();
        let mut candidates: Vec<_> = self
            .connected_routes()
            .chain(self.reachable_statics())
            .chain(self.ospf.iter().flat_map(|p| p.routes(self)))
            .chain(self.rip.iter().flat_map(|r| r.routes(self)))
            .collect();
        candidates.sort_by_key(|r| r.distance);
        candidates
            .into_iter()
            .filter(|r| match seen.entry((r.dst, r.mask)) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert((r.kind, r.distance));
                    true
                }
                std::collections::btree_map::Entry::Occupied(e) => {
                    r.kind == RouteKind::Static && *e.get() == (r.kind, r.distance)
                }
            })
            .collect()
    }

    /// Whether `ip` belongs to one of this device's interfaces.
    pub fn owns_ip(&self, ip: Ipv4Addr) -> bool {
        self.interfaces
            .iter()
            .flatten()
            .any(|i| self.operational(i.port) && i.ip == Some(ip))
    }

    // ------------------------------------------------------------------
    // Sending
    // ------------------------------------------------------------------

    /// Sends an IPv4 datagram. Routing selects the egress interface and
    /// next hop; ARP resolves the next hop (holding the datagram while
    /// resolution is in progress).
    pub fn send_ipv4(
        &mut self,
        ctx: &mut NetCtx,
        dst: Ipv4Addr,
        protocol: Ipv4Protocol,
        payload: Vec<u8>,
    ) -> Result<(), SendError> {
        let route = self.lookup_route(dst).ok_or(SendError::NoRoute)?;
        let src = self
            .interface(route.out_iface)
            .filter(|i| i.is_usable())
            .and_then(|i| i.ip)
            .ok_or(SendError::InterfaceDown)?;
        self.send_ipv4_from(ctx, src, dst, protocol, payload)
    }

    /// Sends an IPv4 datagram with an explicit source address. Routing and
    /// ARP still select the egress interface and next hop. Applications
    /// needing a specific source (multi-homed hosts, DHCP) use this form.
    pub fn send_ipv4_from(
        &mut self,
        ctx: &mut NetCtx,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: Ipv4Protocol,
        payload: Vec<u8>,
    ) -> Result<(), SendError> {
        let mut pkt = Ipv4Packet::new(src, dst, protocol, payload);
        pkt.ttl = self.origin_ttl;
        pkt.dont_fragment = protocol == Ipv4Protocol::Tcp;
        self.send_packet(ctx, pkt)
    }

    /// Originates a packet with explicit TTL and DF, assigning a fresh ID.
    pub fn send_packet(&mut self, ctx: &mut NetCtx, mut pkt: Ipv4Packet) -> Result<(), SendError> {
        let route = self.lookup_route(pkt.dst).ok_or(SendError::NoRoute)?;
        self.ident = self.ident.wrapping_add(1);
        pkt.identification = self.ident;
        self.transmit_packet(
            ctx,
            route.out_iface,
            route.gateway.unwrap_or(pkt.dst),
            pkt,
            true,
        )
    }

    /// Sends a unicast UDP datagram. The source address is taken from the
    /// egress interface, and the UDP checksum includes the IP pseudo-header.
    pub fn send_udp(
        &mut self,
        ctx: &mut NetCtx,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: Vec<u8>,
    ) -> Result<(), SendError> {
        let route = self.lookup_route(dst).ok_or(SendError::NoRoute)?;
        let src = self
            .interface(route.out_iface)
            .filter(|i| i.is_usable())
            .and_then(|i| i.ip)
            .ok_or(SendError::InterfaceDown)?;
        let udp = UdpDatagram::new(src_port, dst_port, payload)
            .with_checksum(IpAddr::V4(src), IpAddr::V4(dst));
        self.send_ipv4_from(ctx, src, dst, Ipv4Protocol::Udp, udp.encode())
    }

    /// Sends a UDP datagram to the limited broadcast address out of `port`.
    ///
    /// This bypasses routing and ARP entirely: an unconfigured DHCP client
    /// has neither a route nor an address, and a server replying to such a
    /// client cannot ARP for `0.0.0.0`. Frames are addressed to the Ethernet
    /// broadcast MAC so switches flood them within the VLAN.
    pub fn send_broadcast_udp(
        &mut self,
        ctx: &mut NetCtx,
        port: u16,
        src_port: u16,
        dst_port: u16,
        payload: Vec<u8>,
    ) -> Result<(), SendError> {
        let src = self
            .interface(port)
            .and_then(|i| i.ip)
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        self.send_broadcast_udp_from(ctx, port, src, src_port, dst_port, payload)
    }

    /// Like [`IpStack::send_broadcast_udp`], but with an explicit IP source.
    /// DHCP clients use `0.0.0.0` even if an old address is still assigned.
    pub fn send_broadcast_udp_from(
        &mut self,
        ctx: &mut NetCtx,
        port: u16,
        src: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload: Vec<u8>,
    ) -> Result<(), SendError> {
        let iface = self
            .interface(port)
            .filter(|i| i.admin_up)
            .cloned()
            .ok_or(SendError::InterfaceDown)?;
        let dst = Ipv4Addr::BROADCAST;
        let udp = UdpDatagram::new(src_port, dst_port, payload)
            .with_checksum(IpAddr::V4(src), IpAddr::V4(dst));
        let mut pkt = Ipv4Packet::new(src, dst, Ipv4Protocol::Udp, udp.encode());
        pkt.ttl = self.origin_ttl;
        self.ident = self.ident.wrapping_add(1);
        pkt.identification = self.ident;
        let frame = Frame::new(BROADCAST, iface.mac, EtherType::Ipv4, pkt.encode());
        self.emit(ctx, port, frame);
        Ok(())
    }

    /// Transmits an already-encoded datagram toward `next_hop` out of
    /// `iface_idx`, using or establishing ARP state.
    pub fn send_via_arp(
        &mut self,
        ctx: &mut NetCtx,
        iface_idx: u16,
        next_hop: Ipv4Addr,
        encoded: Vec<u8>,
    ) -> Result<(), SendError> {
        let now = ctx.now();
        let iface = self
            .interface(iface_idx)
            .filter(|i| i.is_usable())
            .cloned()
            .ok_or(SendError::InterfaceDown)?;

        if let Some(entry) = self
            .arp
            .get(next_hop, now)
            .copied()
            .filter(|e| e.port == iface_idx)
        {
            let frame = Frame::new(entry.mac, iface.mac, EtherType::Ipv4, encoded);
            self.emit(ctx, iface.port, frame);
            return Ok(());
        }

        // Hold the packet and drive ARP resolution.
        let pending = self.pending.entry(next_hop).or_default();
        // One fragmented datagram can occupy more than eight frames.
        let fragmented = encoded
            .get(6..8)
            .is_some_and(|h| u16::from_be_bytes([h[0], h[1]]) & 0x3fff != 0);
        if pending.packets.len()
            >= if fragmented {
                2048
            } else {
                ARP_PENDING_QUEUE_LEN
            }
            || (fragmented
                && pending
                    .packets
                    .iter()
                    .map(|p| p.encoded.len())
                    .sum::<usize>()
                    + encoded.len()
                    > 131072)
        {
            ctx.log(
                sund_sim::LogKind::FrameDrop,
                Some(iface.port),
                format!("ARP hold queue full for {}, dropping datagram", next_hop),
            );
            return Err(SendError::ArpFailed);
        }
        let first_for_dst = pending.packets.is_empty();
        pending.packets.push_back(PendingPacket {
            out_iface: iface_idx,
            encoded,
        });
        if first_for_dst {
            pending.retries = 0;
            self.send_arp_request(ctx, iface_idx, next_hop);
            ctx.schedule_timer(
                ARP_RETRANSMIT_INTERVAL,
                timers::id(timers::ARP_RETRANSMIT, timers::ip_aux(next_hop)),
            );
        }
        Ok(())
    }

    /// Sends an ARP request for `target` out of `iface_idx`.
    pub fn send_arp_request(&mut self, ctx: &mut NetCtx, iface_idx: u16, target: Ipv4Addr) {
        let Some(iface) = self.interface(iface_idx).filter(|i| i.is_usable()).cloned() else {
            return;
        };
        let sender_ip = iface.ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let arp = ArpPacket::request(iface.mac, sender_ip, target);
        let frame = Frame::new(BROADCAST, iface.mac, EtherType::Arp, arp.encode());
        self.emit(ctx, iface.port, frame);
    }

    /// Counts and transmits a frame out of an interface.
    pub(crate) fn emit(&mut self, ctx: &mut NetCtx, port: u16, mut frame: Frame) {
        if !self.operational(port) {
            return;
        }
        let physical = if let Some(sub) = self.dot1q.get(&port) {
            if !sub.native {
                frame
                    .vlans
                    .push(sund_packet::ethernet::VlanTag::new(sub.vlan.unwrap()));
            }
            sub.parent
        } else {
            port
        };
        if let Some(iface) = self
            .interfaces
            .get_mut(port as usize)
            .and_then(|o| o.as_mut())
        {
            iface.counters.packets_out += 1;
            iface.counters.bytes_out += frame.wire_len() as u64;
        }
        if let Some(q) = &mut self.bridge_output {
            q.push((physical, frame));
        } else {
            ctx.transmit(physical, frame);
        }
    }

    // ------------------------------------------------------------------
    // Receiving
    // ------------------------------------------------------------------

    /// Processes a frame that arrived on `port`. Call this from the
    /// device's `handle_frame`.
    pub fn receive_frame(&mut self, ctx: &mut NetCtx, port: u16, frame: Frame) {
        if frame.vlans.len() > 1 || !self.operational(port) {
            return;
        }
        let port = match frame.outer_vlan() {
            Some(tag) => match self
                .dot1q
                .iter()
                .find(|(_, s)| s.parent == port && s.vlan == Some(tag))
            {
                Some((&id, _)) => id,
                None => {
                    ctx.log(
                        sund_sim::LogKind::FrameDrop,
                        Some(port),
                        "No matching 802.1Q interface",
                    );
                    return;
                }
            },
            None => self
                .dot1q
                .iter()
                .find(|(_, s)| s.parent == port && s.native)
                .map_or(port, |(&p, _)| p),
        };
        if !self.operational(port) {
            return;
        }
        // Accept frames addressed to this port's MAC, or broadcast.
        let iface_mac = self.interface(port).map(|i| i.mac);
        let Some(my_mac) = iface_mac else {
            return;
        };
        // Count everything the port delivered (before filtering).
        if let Some(iface) = self
            .interfaces
            .get_mut(port as usize)
            .and_then(|o| o.as_mut())
        {
            iface.counters.packets_in += 1;
            iface.counters.bytes_in += frame.wire_len() as u64;
        }
        if frame.ethertype == EtherType::Ipv6 {
            self.receive_v6(ctx, port, &frame);
            return;
        }
        if !(frame.dst == my_mac
            || frame.dst.is_broadcast()
            || (self.ospf.is_some()
                && frame.dst == sund_packet::ospf::MAC
                && frame.payload.get(16..20) == Some(&sund_packet::ospf::GROUP.octets()))
            || (frame.dst == sund_packet::ospf::ALL_DR_MAC
                && frame.payload.get(16..20) == Some(&sund_packet::ospf::ALL_DR.octets())
                && self.ospf.as_ref().is_some_and(|p| p.listens_to_dr(port)))
            || (self.rip.is_some()
                && frame.dst == crate::rip::MAC
                && frame.payload.get(16..20) == Some(&crate::rip::GROUP.octets())))
        {
            return; // not for us; hosts/routers do not snoop (v1)
        }
        match frame.ethertype {
            EtherType::Arp => {
                if let Ok(arp) = ArpPacket::decode(&frame.payload) {
                    self.receive_arp(ctx, port, arp);
                }
            }
            EtherType::Ipv4 => match Ipv4Packet::decode(&frame.payload) {
                Ok(pkt) => {
                    let pkt = pkt.into_unpadded();
                    self.receive_ipv4(ctx, port, pkt);
                }
                Err(e) => {
                    ctx.log(
                        sund_sim::LogKind::Info,
                        Some(port),
                        format!("dropped malformed IPv4 packet: {e}"),
                    );
                }
            },
            other => {
                ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    format!("ignored frame ethertype {}", other),
                );
            }
        }
    }

    fn receive_arp(&mut self, ctx: &mut NetCtx, port: u16, arp: ArpPacket) {
        let now = ctx.now();
        if self.observe_arp(ctx, port, &arp) {
            return;
        }
        // Learn/refresh the sender mapping (RFC 826: update existing entry
        // for the sender before deciding whether the packet is for us).
        if arp.sender_ip != Ipv4Addr::UNSPECIFIED {
            let entry = ArpEntry {
                mac: arp.sender_mac,
                port,
                expires: now.as_duration() + ARP_TIMEOUT,
                learned_at: now.as_duration(),
                permanent: false,
            };
            let changed = self
                .arp
                .peek(arp.sender_ip)
                .map(|old| old.mac != arp.sender_mac || old.port != port)
                .unwrap_or(true);
            if changed {
                ctx.log(
                    sund_sim::LogKind::ArpAdd,
                    Some(port),
                    format!(
                        "{} is-at {} (entry {}s)",
                        arp.sender_ip,
                        arp.sender_mac,
                        ARP_TIMEOUT.as_secs()
                    ),
                );
            }
            self.arp.insert(arp.sender_ip, entry);
        }

        let is_mine = self.interface(port).and_then(|i| i.ip) == Some(arp.target_ip);
        if arp.is_request() && (is_mine || self.nat_alias(port, arp.target_ip)) {
            // Reply with our address for the target interface.
            let iface = self.interface(port).filter(|i| i.is_usable()).cloned();
            if let Some(iface) = iface {
                let reply =
                    ArpPacket::reply(iface.mac, arp.target_ip, arp.sender_mac, arp.sender_ip);
                let frame = Frame::new(arp.sender_mac, iface.mac, EtherType::Arp, reply.encode());
                self.emit(ctx, port, frame);
            }
            return;
        }
        if arp.is_reply() && is_mine {
            ctx.log(
                sund_sim::LogKind::ArpAdd,
                Some(port),
                format!("ARP reply: {} is-at {}", arp.sender_ip, arp.sender_mac),
            );
            // Flush held datagrams toward this next hop.
            self.flush_pending(ctx, arp.sender_ip);
        }
    }

    /// Transmits all datagrams held for `next_hop`.
    fn flush_pending(&mut self, ctx: &mut NetCtx, next_hop: Ipv4Addr) {
        let now = ctx.now();
        let Some(pending) = self.pending.remove(&next_hop) else {
            return;
        };
        let entry = match self.arp.get(next_hop, now).copied() {
            Some(e) => e,
            None => return,
        };
        for pkt in pending.packets {
            if entry.port != pkt.out_iface {
                continue;
            }
            let iface = self.interface(pkt.out_iface).cloned();
            if let Some(iface) = iface {
                let frame = Frame::new(entry.mac, iface.mac, EtherType::Ipv4, pkt.encoded);
                ctx.log(
                    sund_sim::LogKind::Info,
                    Some(iface.port),
                    format!("released datagram held for ARP {}", next_hop),
                );
                self.emit(ctx, iface.port, frame);
            }
        }
    }

    /// Processes an IPv4 datagram that arrived on `port`.
    pub fn receive_ipv4(&mut self, ctx: &mut NetCtx, port: u16, pkt: Ipv4Packet) {
        if let Some(filters) = &mut self.filters
            && !filters.allow(ctx, port, crate::acl::Direction::In, &pkt)
        {
            return;
        }
        // Limited broadcast is delivered to local UDP services (DHCP) on
        // every host/router. Helpers originate a separate routed DHCP datagram.
        if pkt.dst == sund_packet::ospf::GROUP
            || pkt.dst == sund_packet::ospf::ALL_DR
            || (pkt.protocol == Ipv4Protocol::Other(89)
                && self.interface(port).and_then(|i| i.ip) == Some(pkt.dst))
        {
            if pkt.protocol == Ipv4Protocol::Other(89) {
                self.ospf_receive(ctx, port, &pkt);
            }
            return;
        }
        if pkt.dst == crate::rip::GROUP {
            if self.rip.is_some()
                && pkt.protocol == Ipv4Protocol::Udp
                && pkt.fragment_offset == 0
                && !pkt.more_fragments
            {
                self.deliver_locally(ctx, port, pkt);
            }
            return;
        }
        let mut pkt = pkt;
        if self.nat.is_some() && !self.translate(ctx, port, None, &mut pkt) {
            return;
        }
        if self.owns_ip(pkt.dst) || pkt.dst.is_broadcast() {
            if pkt.fragment_offset != 0 || pkt.more_fragments {
                let Some(reassembled) = self.reassemble(ctx, pkt) else {
                    return;
                };
                pkt = reassembled;
            }
            self.deliver_locally(ctx, port, pkt);
        } else if self.forwarding {
            self.forward(ctx, port, pkt);
        } else {
            ctx.log(
                sund_sim::LogKind::Info,
                Some(port),
                format!("dropped {} (not addressed to us)", pkt.summary()),
            );
        }
    }

    fn deliver_locally(&mut self, ctx: &mut NetCtx, port: u16, pkt: Ipv4Packet) {
        match pkt.protocol {
            Ipv4Protocol::Icmp => match Icmpv4::decode(&pkt.payload) {
                Ok(icmp) => {
                    if pkt.dst.is_broadcast() {
                        return;
                    }
                    self.observe_icmp(ctx, pkt.src, pkt.dst, &icmp);
                    if let Some(reply) = icmp.echo_reply_for() {
                        let _ = self.send_ipv4_from(
                            ctx,
                            pkt.dst,
                            pkt.src,
                            Ipv4Protocol::Icmp,
                            reply.encode(),
                        );
                    } else {
                        self.receive_icmp(ctx, port, pkt.src, icmp, pkt.ttl)
                    }
                }
                Err(e) => ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    format!("malformed ICMP from {}: {e}", pkt.src),
                ),
            },
            Ipv4Protocol::Udp => match UdpDatagram::decode(&pkt.payload) {
                Ok(udp) => {
                    if !udp.verify_checksum(IpAddr::V4(pkt.src), IpAddr::V4(pkt.dst)) {
                        ctx.log(
                            sund_sim::LogKind::FrameDrop,
                            Some(port),
                            format!("dropped UDP from {} with bad checksum", pkt.src),
                        );
                    } else {
                        self.receive_udp(ctx, port, pkt.src, udp, &pkt);
                    }
                }
                Err(e) => ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    format!("malformed UDP from {}: {e}", pkt.src),
                ),
            },
            Ipv4Protocol::Tcp => self.receive_tcp(ctx, pkt),
            other => {
                ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    format!("ignored IP protocol {} from {}", other, pkt.src),
                );
            }
        }
    }

    /// Dispatches a locally delivered UDP datagram to a service or an
    /// outstanding client query. Unknown ports still get ICMP port
    /// unreachable, matching the pre-application behavior.
    fn receive_udp(
        &mut self,
        ctx: &mut NetCtx,
        port: u16,
        src: Ipv4Addr,
        udp: UdpDatagram,
        original: &Ipv4Packet,
    ) {
        if original.dst == crate::rip::GROUP {
            if udp.src_port == 520 && udp.dst_port == 520 {
                self.rip_update(ctx, port, src, &udp.payload);
            }
            return;
        }
        match udp.dst_port {
            DHCP_CLIENT_PORT => self.receive_dhcp_client(ctx, port, src, udp),
            DHCP_SERVER_PORT => self.receive_dhcp_server(ctx, port, src, udp, original.dst),
            DNS_PORT => self.receive_dns(ctx, port, src, udp),
            other => {
                if self.dns_queries.iter().any(|q| q.src_port == other) {
                    self.receive_dns(ctx, port, src, udp);
                } else if !self.dispatch_udp(ctx, src, original.dst, udp)
                    && !original.dst.is_broadcast()
                {
                    let icmp = Icmpv4::dest_unreachable(CODE_PORT_UNREACHABLE, &original.encode());
                    let _ = self.send_ipv4(ctx, src, Ipv4Protocol::Icmp, icmp.encode());
                }
            }
        }
    }

    /// Handles an OFFER/ACK/NAK addressed to a DHCP client session.
    fn receive_dhcp_client(
        &mut self,
        ctx: &mut NetCtx,
        port: u16,
        src: Ipv4Addr,
        udp: UdpDatagram,
    ) {
        let msg = match DhcpMessage::decode(&udp.payload) {
            Ok(msg) => msg,
            Err(e) => {
                ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    format!("malformed DHCP reply from {src}: {e}"),
                );
                return;
            }
        };
        if msg.op != Op::BootReply {
            return;
        }
        let xid = msg.xid;
        let Some(idx) = self
            .dhcp_sessions
            .iter()
            .position(|r| r.session.xid() == xid)
        else {
            ctx.log(
                sund_sim::LogKind::Info,
                Some(port),
                format!("ignored DHCP reply for unknown transaction {xid}"),
            );
            return;
        };
        let offer = DhcpOffer {
            server: msg.server_identifier().unwrap_or(src),
            ip: msg.yiaddr,
            mask: msg.subnet_mask(),
            gateway: msg.routers().into_iter().next(),
            dns: msg.dns_servers(),
            lease: msg.lease_time().map(|s| Duration::from_secs(s as u64)),
        };
        match msg.message_type() {
            Some(MessageType::Offer) => {
                if self.dhcp_sessions[idx].session.on_offer(xid, offer.clone()) {
                    ctx.log(
                        sund_sim::LogKind::App,
                        Some(port),
                        format!("DHCP OFFER {} from {}", offer.ip, offer.server),
                    );
                }
            }
            Some(MessageType::Ack) => {
                if self.dhcp_sessions[idx].session.on_ack(xid, offer) {
                    let outcome = self.dhcp_sessions[idx]
                        .session
                        .outcome()
                        .cloned()
                        .expect("ACK sets an outcome");
                    self.apply_dhcp_outcome(ctx, port, &outcome);
                    self.finish_dhcp(ctx, idx, Some(outcome), None);
                }
            }
            Some(MessageType::Nak) => {
                self.dhcp_sessions[idx]
                    .session
                    .on_nak(xid, "received DHCP NAK");
                ctx.log(
                    sund_sim::LogKind::App,
                    Some(port),
                    format!("DHCP NAK from {src}"),
                );
            }
            _ => {}
        }
    }

    /// Handles DISCOVER/REQUEST addressed to the DHCP server pool.
    fn receive_dhcp_server(
        &mut self,
        ctx: &mut NetCtx,
        port: u16,
        src: Ipv4Addr,
        udp: UdpDatagram,
        dst: Ipv4Addr,
    ) {
        let mut msg = match DhcpMessage::decode(&udp.payload) {
            Ok(msg) => msg,
            Err(e) => {
                ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    format!("malformed DHCP request from {src}: {e}"),
                );
                return;
            }
        };
        if msg.op == Op::BootReply {
            // A remote server returns a BOOTREPLY to giaddr:67. Only a
            // configured helper can return it to this specific LAN.
            if udp.src_port != DHCP_SERVER_PORT || dst != msg.giaddr || msg.giaddr.is_unspecified()
            {
                return;
            }
            let target = self.helpers.iter().find_map(|(&p, &server)| {
                (src == server && self.operational(p) && self.interface(p)?.ip == Some(msg.giaddr))
                    .then_some(p)
            });
            if let Some(out) = target {
                ctx.log(
                    sund_sim::LogKind::App,
                    Some(out),
                    format!("DHCP relay reply from {src} via {}", msg.giaddr),
                );
                if let Err(e) = self.send_broadcast_udp_from(
                    ctx,
                    out,
                    src,
                    DHCP_SERVER_PORT,
                    DHCP_CLIENT_PORT,
                    msg.encode(),
                ) {
                    ctx.log(
                        sund_sim::LogKind::FrameDrop,
                        Some(out),
                        format!("DHCP relay delivery failed {e:?}"),
                    );
                }
            }
            return;
        }
        if msg.op != Op::BootRequest || msg.hops >= 16 {
            return;
        }
        if msg.giaddr.is_unspecified() {
            if udp.src_port != DHCP_CLIENT_PORT {
                return;
            }
            if dst.is_broadcast()
                && let Some(&server) = self.helpers.get(&port)
            {
                let Some(ip) = self.interface(port).and_then(|p| p.ip) else {
                    return;
                };
                msg.giaddr = ip;
                msg.hops += 1;
                ctx.log(
                    sund_sim::LogKind::App,
                    Some(port),
                    format!("DHCP relay request giaddr {ip} to {server}"),
                );
                if let Err(e) = self.send_udp(
                    ctx,
                    server,
                    DHCP_SERVER_PORT,
                    DHCP_SERVER_PORT,
                    msg.encode(),
                ) {
                    ctx.log(
                        sund_sim::LogKind::FrameDrop,
                        Some(port),
                        format!("DHCP relay failed {e:?}"),
                    );
                }
                return;
            }
        } else if udp.src_port != DHCP_SERVER_PORT || dst.is_broadcast() {
            return;
        }
        let Some(kind) = msg.message_type() else {
            return;
        };
        let Some(server_ip) = self.interface(port).and_then(|i| i.ip) else {
            ctx.log(
                sund_sim::LogKind::Info,
                Some(port),
                "DHCP request on an unnumbered interface; no server identifier",
            );
            return;
        };
        let mac = msg.client_mac();
        let now_ticks = ctx.now().as_duration().as_secs();
        let xid = msg.xid;

        if msg.server_identifier().is_some_and(|ip| !self.owns_ip(ip)) {
            return;
        }
        let link_ip = if msg.giaddr.is_unspecified() {
            server_ip
        } else {
            msg.giaddr
        };
        let mut reserved: Vec<_> = self.configured_interfaces().filter_map(|p| p.ip).collect();
        reserved.push(link_ip);
        let mut reply = {
            let Some(pool) = self.dhcp_pool.as_mut() else {
                ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    "DHCP request received but no pool is configured",
                );
                return;
            };
            if let Some(mask) = pool.mask()
                && (u32::from(link_ip) ^ u32::from(pool.start())) & u32::from(mask) != 0
            {
                ctx.log(
                    sund_sim::LogKind::FrameDrop,
                    Some(port),
                    format!("DHCP pool does not cover {link_ip}"),
                );
                return;
            }
            match kind {
                MessageType::Discover => {
                    let Some(offer) = pool.offer_excluding(mac, now_ticks, &reserved) else {
                        ctx.log(
                            sund_sim::LogKind::App,
                            Some(port),
                            format!(
                                "DHCP DISCOVER from {} rejected: pool exhausted",
                                format_mac(mac)
                            ),
                        );
                        return;
                    };
                    ctx.log(
                        sund_sim::LogKind::App,
                        Some(port),
                        format!(
                            "DHCP DISCOVER from {} -> OFFER {}",
                            format_mac(mac),
                            offer.ip
                        ),
                    );
                    dhcp_reply_from_pool(pool, MessageType::Offer, xid, mac, offer.ip, server_ip)
                }
                MessageType::Request => {
                    let requested = msg.requested_ip().unwrap_or(Ipv4Addr::UNSPECIFIED);
                    if !pool.commit(mac, requested, now_ticks) {
                        ctx.log(
                            sund_sim::LogKind::App,
                            Some(port),
                            format!("DHCP REQUEST from {} rejected with NAK", format_mac(mac)),
                        );
                        DhcpMessage::reply(
                            Op::BootReply,
                            MessageType::Nak,
                            xid,
                            mac,
                            Ipv4Addr::UNSPECIFIED,
                            server_ip,
                        )
                    } else {
                        ctx.log(
                            sund_sim::LogKind::App,
                            Some(port),
                            format!("DHCP REQUEST from {} -> ACK {}", format_mac(mac), requested),
                        );
                        dhcp_reply_from_pool(pool, MessageType::Ack, xid, mac, requested, server_ip)
                    }
                }
                MessageType::Release | MessageType::Decline => {
                    pool.release(mac);
                    return;
                }
                _ => return,
            }
        };

        reply.giaddr = msg.giaddr;
        if let Some(info) = msg
            .options
            .iter()
            .find(|o| matches!(o, DhcpOption::Unknown { code: 82, .. }))
        {
            reply.options.push(info.clone());
        }
        let bytes = reply.encode();
        let result = if msg.giaddr.is_unspecified() {
            self.send_broadcast_udp(ctx, port, DHCP_SERVER_PORT, DHCP_CLIENT_PORT, bytes)
        } else {
            self.send_udp(ctx, msg.giaddr, DHCP_SERVER_PORT, DHCP_SERVER_PORT, bytes)
        };
        if let Err(e) = result {
            ctx.log(
                sund_sim::LogKind::Info,
                Some(port),
                format!("could not send DHCP reply: {e:?}"),
            );
        }
    }

    /// Handles a DNS query (server side) or a matching response (client).
    fn receive_dns(&mut self, ctx: &mut NetCtx, port: u16, src: Ipv4Addr, udp: UdpDatagram) {
        let msg = match DnsMessage::decode(&udp.payload) {
            Ok(msg) => msg,
            Err(e) => {
                ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    format!("malformed DNS message from {src}: {e}"),
                );
                return;
            }
        };
        if msg.is_response() {
            let Some(question) = msg.questions.first() else {
                return;
            };
            let Some(idx) = self.dns_queries.iter().position(|q| {
                q.session.id() == msg.id
                    && q.src_port == udp.dst_port
                    && q.server == src
                    && udp.src_port == DNS_PORT
                    && question.is_a()
                    && msg.questions.len() == 1
            }) else {
                return; // response for a query we did not send
            };
            if !matches!(msg.rcode(), 0 | 3) {
                return;
            }
            let mut ttl = u32::MAX;
            let addresses: Vec<_> = msg
                .answers
                .iter()
                .filter(|a| a.name == question.name)
                .filter_map(|a| {
                    let ip = a.a_ip()?;
                    ttl = ttl.min(a.ttl);
                    Some(ip)
                })
                .collect();
            let accepted = self.dns_queries[idx].session.on_response(
                msg.id,
                question.name.as_str(),
                addresses.clone(),
                msg.is_nxdomain(),
            );
            if accepted {
                let error = match self.dns_queries[idx].session.state() {
                    DnsQueryState::Failed(e) => Some(e.clone()),
                    _ => None,
                };
                let name = self.dns_queries[idx].session.name().to_string();
                let now = ctx.now().as_duration();
                self.dns_cache
                    .retain(|e| e.expires > now && !(e.name == name && e.server == src));
                if error.is_none() && !msg.is_nxdomain() && !addresses.is_empty() && ttl > 0 {
                    if self.dns_cache.len() >= 128 {
                        self.dns_cache.remove(0);
                    }
                    self.dns_cache.push(DnsCacheEntry {
                        name: name.clone(),
                        server: src,
                        addresses: addresses.clone(),
                        expires: now.saturating_add(Duration::from_secs(ttl.into())),
                    });
                }
                self.finish_dns(ctx, idx, addresses, msg.is_nxdomain(), error);
                ctx.log(
                    sund_sim::LogKind::App,
                    Some(port),
                    format!("DNS lookup {} resolved", name),
                );
            }
            return;
        }

        if self.dns_zone.is_empty() {
            return; // no service; the query is silently ignored
        }
        let Some(question) = msg.questions.first() else {
            return;
        };
        let reply = if question.qtype == TYPE_A
            && question.qclass == CLASS_IN
            && let Some(addresses) = self.dns_zone.resolve(question.name.as_str())
        {
            let answers = addresses
                .into_iter()
                .filter_map(|ip| DnsRecord::a(question.name.as_str(), ip, 60).ok())
                .collect();
            DnsMessage::response(msg.id, question, answers)
        } else {
            DnsMessage::nxdomain(msg.id, question)
        };
        if let Err(e) = self.send_udp(ctx, src, DNS_PORT, udp.src_port, reply.encode()) {
            ctx.log(
                sund_sim::LogKind::Info,
                Some(port),
                format!("could not send DNS reply: {e:?}"),
            );
        }
    }

    /// Replaces the DHCP pool with the usable host range of `network`/`mask`.
    /// Existing gateway, DNS, and lease settings are preserved.
    pub fn set_dhcp_pool_network(
        &mut self,
        network: Ipv4Addr,
        mask: Ipv4Addr,
    ) -> Result<(), String> {
        let bits = u32::from(mask);
        let inverted = !bits;
        if bits == 0 || inverted & (inverted.wrapping_add(1)) != 0 {
            return Err("invalid subnet mask".to_string());
        }
        let net = u32::from(network) & bits;
        let broadcast = net | inverted;
        // Never offer the server's own interface addresses (in IOS a router
        // interface is normally the default router, not a client address).
        let excluded: Vec<u32> = self
            .interfaces
            .iter()
            .flatten()
            .filter_map(|iface| iface.ip)
            .map(u32::from)
            .filter(|ip| *ip & bits == net)
            .collect();
        let mut start = net.wrapping_add(1);
        let mut end = broadcast.wrapping_sub(1);
        while excluded.contains(&start) && start < end {
            start = start.wrapping_add(1);
        }
        while excluded.contains(&end) && end > start {
            end = end.wrapping_sub(1);
        }
        if start > end {
            return Err("network has no usable host addresses".to_string());
        }
        let old = self.dhcp_pool.take();
        let lease = old
            .as_ref()
            .map(DhcpServerLeases::lease_seconds)
            .unwrap_or(86_400);
        let mut pool = DhcpServerLeases::new(Ipv4Addr::from(start), Ipv4Addr::from(end), lease)?
            .with_mask(mask);
        if let Some(old) = old {
            if let Some(gateway) = old.gateway() {
                pool = pool.with_gateway(gateway);
            }
            if !old.dns().is_empty() {
                pool = pool.with_dns(old.dns().to_vec());
            }
        }
        self.dhcp_pool = Some(pool);
        Ok(())
    }

    /// Applies a successful DHCP configuration to the requesting interface.
    fn apply_dhcp_outcome(&mut self, ctx: &mut NetCtx, port: u16, outcome: &DhcpOutcome) {
        if let Some(iface) = self.interface_mut(port) {
            iface.ip = Some(outcome.ip);
            if let Some(mask) = outcome.mask {
                iface.mask = Some(mask);
            }
        }
        if let Some(gateway) = outcome.gateway {
            self.static_routes.add(Route {
                dst: Ipv4Addr::UNSPECIFIED,
                mask: Ipv4Addr::UNSPECIFIED,
                gateway: Some(gateway),
                out_iface: port,
                kind: RouteKind::Static,
                distance: 1,
            });
        }
        ctx.log(
            sund_sim::LogKind::IfState,
            Some(port),
            format!(
                "DHCP bound {} on {} via {} (server {})",
                outcome.ip,
                self.interface(port).map(|i| i.name.as_str()).unwrap_or("?"),
                outcome
                    .gateway
                    .map_or("no gateway".to_string(), |g| g.to_string()),
                outcome.server
            ),
        );
    }

    fn receive_icmp(
        &mut self,
        ctx: &mut NetCtx,
        port: u16,
        src: Ipv4Addr,
        icmp: Icmpv4,
        pkt_ttl: u8,
    ) {
        match icmp.msg_type {
            TYPE_ECHO_REPLY => {
                // Match a ping session by identifier (session id) and
                // sequence number. The reply's TTL tells us how far the
                // responder's reply traveled — Windows-style ping shows it.
                let id = icmp.echo_id() as u32;
                let seq = icmp.echo_seq();
                let now = ctx.now();
                // The IP TTL of this reply packet as received.
                let reply_ttl = pkt_ttl;
                if let Some(session) = self.ping_sessions.iter_mut().find(|s| s.id == id) {
                    if let Some(rtt) = session.on_reply(seq, now.as_duration(), reply_ttl) {
                        ctx.log(
                            sund_sim::LogKind::App,
                            Some(port),
                            format!(
                                "ping reply from {} seq={} rtt {} ms",
                                src,
                                seq,
                                rtt.as_millis()
                            ),
                        );
                    }
                }
            }
            TYPE_DEST_UNREACHABLE | TYPE_TIME_EXCEEDED => {
                if icmp.msg_type == TYPE_DEST_UNREACHABLE && icmp.code == 4 {
                    self.learn_mtu(ctx, &icmp);
                }
                if icmp.payload.get(9) != Some(&1) {
                    return;
                }
                // Quote: original IP header (20 bytes) + original ICMP
                // header (8 bytes); id/seq at bytes 24..28.
                let quoted = &icmp.payload;
                let id = quoted
                    .get(24..26)
                    .map(|b| u16::from_be_bytes([b[0], b[1]]))
                    .unwrap_or(0) as u32;
                let seq = quoted
                    .get(26..28)
                    .map(|b| u16::from_be_bytes([b[0], b[1]]))
                    .unwrap_or(0);
                let orig_dst = quoted
                    .get(16..20)
                    .map(|b| Ipv4Addr::new(b[0], b[1], b[2], b[3]));
                if let Some(session) = self.ping_sessions.iter_mut().find(|s| s.id == id) {
                    let applies = orig_dst.map(|d| d == session.config.dst).unwrap_or(false);
                    if applies {
                        session.on_error(seq);
                        ctx.log(
                            sund_sim::LogKind::App,
                            Some(port),
                            format!("ping to {}: {}", session.config.dst, icmp.summary()),
                        );
                    }
                }
            }
            other => {
                ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    format!("ICMP type {other} from {} ignored", src),
                );
            }
        }
    }

    fn forward(&mut self, ctx: &mut NetCtx, in_port: u16, mut pkt: Ipv4Packet) {
        let src = pkt.src;
        let dst = pkt.dst;
        let original = pkt.encode();

        // TTL check before decrementing (RFC 1812 §5.3.1).
        if pkt.ttl <= 1 {
            let icmp = Icmpv4::time_exceeded(CODE_TTL_EXPIRED, &original);
            ctx.log(
                sund_sim::LogKind::Info,
                Some(in_port),
                format!("TTL expired forwarding {} -> {}", src, dst),
            );
            let _ = self.send_ipv4(ctx, src, Ipv4Protocol::Icmp, icmp.encode());
            return;
        }
        pkt.ttl -= 1;

        let Some(route) = self.flow_route(src, dst) else {
            let icmp = Icmpv4::dest_unreachable(CODE_NET_UNREACHABLE, &original);
            ctx.log(
                sund_sim::LogKind::RouteChange,
                Some(in_port),
                format!(
                    "no route to {}, sent destination-unreachable to {}",
                    dst, src
                ),
            );
            let _ = self.send_ipv4(ctx, src, Ipv4Protocol::Icmp, icmp.encode());
            return;
        };
        let out_iface_idx = route.out_iface;
        if self.nat.is_some() && !self.translate(ctx, in_port, Some(out_iface_idx), &mut pkt) {
            return;
        }
        if let Some(filters) = &mut self.filters
            && !filters.allow(ctx, out_iface_idx, crate::acl::Direction::Out, &pkt)
        {
            return;
        }
        let Some(out_iface) = self
            .interface(out_iface_idx)
            .filter(|i| i.is_usable())
            .cloned()
        else {
            let icmp = Icmpv4::dest_unreachable(CODE_HOST_UNREACHABLE, &original);
            ctx.log(
                sund_sim::LogKind::Info,
                Some(in_port),
                format!("egress interface down forwarding to {}", dst),
            );
            let _ = self.send_ipv4(ctx, src, Ipv4Protocol::Icmp, icmp.encode());
            return;
        };

        let next_hop = route.gateway.unwrap_or(dst);
        let mtu = self.mtu(out_iface_idx);
        if pkt.total_len() > mtu && pkt.dont_fragment {
            if pkt.fragment_offset == 0
                && !(pkt.protocol == Ipv4Protocol::Icmp
                    && matches!(pkt.payload.first(), Some(3 | 4 | 5 | 11 | 12)))
            {
                let mut error = Icmpv4::dest_unreachable(4, &original);
                error.rest[2..].copy_from_slice(&(mtu as u16).to_be_bytes());
                let _ = self.send_ipv4(ctx, src, Ipv4Protocol::Icmp, error.encode());
            }
            ctx.log(
                sund_sim::LogKind::FrameDrop,
                Some(in_port),
                format!("DF set, fragmentation needed MTU {mtu}"),
            );
            return;
        }

        ctx.log(
            sund_sim::LogKind::Info,
            Some(in_port),
            format!(
                "forwarded {} -> {} out {} (ttl now {})",
                pkt.src, dst, out_iface.name, pkt.ttl
            ),
        );
        if let Err(err) = self.transmit_packet(ctx, out_iface_idx, next_hop, pkt, false) {
            ctx.log(
                sund_sim::LogKind::FrameDrop,
                Some(in_port),
                format!("IPv4 forwarding failed {err:?}"),
            );
        }
    }

    // ------------------------------------------------------------------
    // DHCP client / server applications
    // ------------------------------------------------------------------

    fn next_app_xid(&mut self) -> u16 {
        self.app_xid = self.app_xid.wrapping_add(1);
        if self.app_xid == 0 {
            self.app_xid = 1;
        }
        self.app_xid
    }

    /// Starts a DHCP acquisition on `port`. DISCOVER is sent immediately;
    /// callers then drive the simulation to quiescence and read the result
    /// with [`IpStack::last_dhcp_result`].
    pub fn dhcp_start(&mut self, ctx: &mut NetCtx, port: u16) -> Result<u32, String> {
        // A DHCP client starts unnumbered (0.0.0.0), so only administrative
        // state is required here, not a configured address.
        let mac = self
            .interface(port)
            .filter(|i| i.admin_up)
            .map(|i| i.mac.0)
            .ok_or("interface is administratively down")?;
        let xid = self.next_app_xid() as u32;
        self.dhcp_sessions.push(DhcpClientRuntime {
            session: DhcpClientSession::new(xid, mac),
            port,
            retries_left: DHCP_MAX_RETRIES,
        });
        let idx = self.dhcp_sessions.len() - 1;
        ctx.log(
            sund_sim::LogKind::App,
            Some(port),
            format!(
                "DHCP: acquiring address via {} ({})",
                self.interface(port)
                    .map(|i| i.name.clone())
                    .unwrap_or_default(),
                format_mac(mac)
            ),
        );
        self.dhcp_send_discover(ctx, idx);
        Ok(xid)
    }

    fn dhcp_send_discover(&mut self, ctx: &mut NetCtx, idx: usize) {
        let (xid, mac, port) = {
            let runtime = &self.dhcp_sessions[idx];
            (runtime.session.xid(), runtime.session.mac(), runtime.port)
        };
        let discover = DhcpMessage::discover(xid, mac, None);
        match self.send_broadcast_udp_from(
            ctx,
            port,
            Ipv4Addr::UNSPECIFIED,
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            discover.encode(),
        ) {
            Ok(()) => {
                ctx.log(
                    sund_sim::LogKind::App,
                    Some(port),
                    format!("DHCP DISCOVER sent (xid {xid:#x})"),
                );
                ctx.schedule_timer(DHCP_TIMEOUT_INTERVAL, timers::id(timers::DHCP_TIMEOUT, xid));
            }
            Err(e) => {
                let error = format!("{e:?}");
                ctx.log(
                    sund_sim::LogKind::App,
                    Some(port),
                    format!("DHCP DISCOVER failed: {error}"),
                );
                self.finish_dhcp(ctx, idx, None, Some(error));
            }
        }
    }

    fn dhcp_send_request(&mut self, ctx: &mut NetCtx, idx: usize) {
        let (xid, mac, port, chosen) = {
            let runtime = &self.dhcp_sessions[idx];
            (
                runtime.session.xid(),
                runtime.session.mac(),
                runtime.port,
                runtime.session.chosen().cloned(),
            )
        };
        let Some(offer) = chosen else {
            return;
        };
        // The session must move to REQUESTING before the frame is sent so a
        // fast ACK in the same virtual instant is correlated correctly.
        self.dhcp_sessions[idx].session.request_sent();
        let request = DhcpMessage::request(xid, mac, offer.ip, offer.server);
        match self.send_broadcast_udp_from(
            ctx,
            port,
            Ipv4Addr::UNSPECIFIED,
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            request.encode(),
        ) {
            Ok(()) => {
                ctx.log(
                    sund_sim::LogKind::App,
                    Some(port),
                    format!("DHCP REQUEST for {} from {}", offer.ip, offer.server),
                );
                ctx.schedule_timer(DHCP_TIMEOUT_INTERVAL, timers::id(timers::DHCP_TIMEOUT, xid));
            }
            Err(e) => {
                let error = format!("{e:?}");
                ctx.log(
                    sund_sim::LogKind::App,
                    Some(port),
                    format!("DHCP REQUEST failed: {error}"),
                );
                self.finish_dhcp(ctx, idx, None, Some(error));
            }
        }
    }

    /// Handles a `DHCP_TIMEOUT` tick. With an offer in hand it sends the
    /// REQUEST; otherwise it retries DISCOVER a bounded number of times.
    pub fn dhcp_timeout_tick(&mut self, ctx: &mut NetCtx, xid: u32) {
        let Some(idx) = self
            .dhcp_sessions
            .iter()
            .position(|r| r.session.xid() == xid)
        else {
            return;
        };
        enum Action {
            Request,
            Retry,
            Fail,
        }
        let action = {
            let runtime = &mut self.dhcp_sessions[idx];
            match runtime.session.state().clone() {
                DhcpClientState::Selecting if runtime.session.chosen().is_some() => Action::Request,
                DhcpClientState::Selecting => {
                    if runtime.retries_left > 0 {
                        runtime.retries_left -= 1;
                        Action::Retry
                    } else {
                        runtime.session.on_timeout();
                        Action::Fail
                    }
                }
                DhcpClientState::Requesting => {
                    runtime.session.on_timeout();
                    if runtime.retries_left > 0 {
                        runtime.retries_left -= 1;
                        Action::Retry
                    } else {
                        Action::Fail
                    }
                }
                _ => return,
            }
        };
        match action {
            Action::Request => self.dhcp_send_request(ctx, idx),
            Action::Retry => self.dhcp_send_discover(ctx, idx),
            Action::Fail => {
                self.finish_dhcp(ctx, idx, None, Some("no DHCP server responded".to_string()))
            }
        }
    }

    fn finish_dhcp(
        &mut self,
        ctx: &mut NetCtx,
        idx: usize,
        outcome: Option<DhcpOutcome>,
        error: Option<String>,
    ) {
        let runtime = self.dhcp_sessions.remove(idx);
        let result = DhcpAttemptResult {
            mac: runtime.session.mac(),
            outcome,
            error,
        };
        ctx.log(sund_sim::LogKind::App, Some(runtime.port), result.summary());
        self.last_dhcp_results.push(result);
        if self.last_dhcp_results.len() > 8 {
            self.last_dhcp_results.remove(0);
        }
    }

    /// The most recent DHCP attempt (successful or failed).
    pub fn last_dhcp_result(&self) -> Option<&DhcpAttemptResult> {
        self.last_dhcp_results.last()
    }

    // ------------------------------------------------------------------
    // DNS client / server applications
    // ------------------------------------------------------------------

    /// Starts a DNS `A` lookup for `name` via `server`.
    pub fn dns_start(
        &mut self,
        ctx: &mut NetCtx,
        server: Ipv4Addr,
        name: impl AsRef<str>,
    ) -> Result<u16, String> {
        let id = self.next_app_xid();
        let src_port = (0..5000)
            .map(|i| 10000 + (id % 5000 + i) % 5000)
            .find(|port| {
                !self.dns_queries.iter().any(|q| q.src_port == *port)
                    && !self
                        .udp_sockets
                        .as_ref()
                        .is_some_and(|m| m.keys().any(|addr| addr.port() == *port))
            })
            .ok_or("no free DNS client ports")?;
        let message = DnsMessage::query(id, name).map_err(|e| e.to_string())?;
        let name = message.questions[0].name.as_str().to_string();
        self.dns_queries.push(DnsQueryRuntime {
            session: DnsQuerySession::new(id, name.as_str()),
            server,
            src_port,
        });
        let idx = self.dns_queries.len() - 1;
        match self.send_udp(ctx, server, src_port, DNS_PORT, message.encode()) {
            Ok(()) => {
                self.dns_queries[idx].session.on_sent();
                ctx.log(
                    sund_sim::LogKind::App,
                    None,
                    format!("nslookup {name} via {server}"),
                );
                ctx.schedule_timer(
                    DNS_TIMEOUT_INTERVAL,
                    timers::id(timers::DNS_TIMEOUT, id as u32),
                );
            }
            Err(e) => {
                let error = format!("{e:?}");
                ctx.log(
                    sund_sim::LogKind::App,
                    None,
                    format!("DNS query for {name} failed: {error}"),
                );
                self.finish_dns(ctx, idx, Vec::new(), false, Some(error));
            }
        }
        Ok(id)
    }

    /// Handles a `DNS_TIMEOUT` tick.
    pub fn dns_timeout_tick(&mut self, ctx: &mut NetCtx, id: u16) {
        let Some(idx) = self.dns_queries.iter().position(|q| q.session.id() == id) else {
            return;
        };
        if self.dns_queries[idx].session.on_timeout() {
            self.finish_dns(
                ctx,
                idx,
                Vec::new(),
                false,
                Some("DNS query timed out".to_string()),
            );
        }
    }

    fn finish_dns(
        &mut self,
        ctx: &mut NetCtx,
        idx: usize,
        addresses: Vec<Ipv4Addr>,
        nxdomain: bool,
        error: Option<String>,
    ) {
        let runtime = self.dns_queries.remove(idx);
        let result = DnsLookupResult {
            name: runtime.session.name().to_string(),
            addresses,
            nxdomain,
            error,
        };
        ctx.log(sund_sim::LogKind::App, None, result.summary());
        self.last_dns_results.push(result);
        if self.last_dns_results.len() > 8 {
            self.last_dns_results.remove(0);
        }
    }

    /// Most recent DNS result for a name (canonical, case-insensitive).
    pub fn last_dns_result_for(&self, name: &str) -> Option<&DnsLookupResult> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        self.last_dns_results.iter().rev().find(|r| r.name == name)
    }

    // ------------------------------------------------------------------
    // Ping application
    // ------------------------------------------------------------------

    /// Starts a ping session; returns its id. The caller should schedule
    /// an initial `PING_SEND` timer (or call [`IpStack::ping_send_tick`]).
    pub fn ping_start(&mut self, ctx: &mut NetCtx, config: PingConfig) -> u32 {
        let id = self.next_ping_id();
        let session = PingSession::new(id, config.clone());
        self.ping_sessions.push(session);
        ctx.log(
            sund_sim::LogKind::App,
            None,
            format!(
                "Type escape sequence to abort. Sending {} {}-byte ICMP Echos to {}, timeout is {}:",
                config.count,
                config.size,
                config.dst,
                format_secs(config.timeout)
            ),
        );
        id
    }

    fn next_ping_id(&self) -> u32 {
        // Ids must be unique among active sessions and fit in u16 for the
        // ICMP echo id field.
        let mut id = (self.ping_sessions.iter().map(|s| s.id).max().unwrap_or(0)).wrapping_add(1);
        while id == 0 || id > u16::MAX as u32 || self.ping_sessions.iter().any(|s| s.id == id) {
            id = id.wrapping_add(1);
            if id > u16::MAX as u32 {
                id = 1;
            }
        }
        id
    }

    /// Handles a `PING_SEND` tick: sends one probe and schedules the rest.
    pub fn ping_send_tick(&mut self, ctx: &mut NetCtx, session_id: u32) {
        let now = ctx.now();
        let Some(idx) = self.ping_sessions.iter().position(|s| s.id == session_id) else {
            return;
        };
        let (dst, seq, more, size) = {
            let s = &mut self.ping_sessions[idx];
            if !s.is_running() || s.remaining_to_send() == 0 {
                return;
            }
            let seq = s.on_sent(now.as_duration());
            let more = s.remaining_to_send() > 0;
            (s.config.dst, seq, more, s.config.size)
        };

        let payload = vec![0x73u8; size as usize]; // 's' for Sund
        let icmp = Icmpv4::echo_request(session_id as u16, seq, payload);
        match self.send_ipv4(ctx, dst, Ipv4Protocol::Icmp, icmp.encode()) {
            Ok(()) => {
                ctx.log(
                    sund_sim::LogKind::App,
                    None,
                    format!("ping seq {} sent to {}", seq, dst),
                );
            }
            Err(e) => {
                // The probe never left; count it as an error outcome.
                if let Some(s) = self.ping_sessions.iter_mut().find(|s| s.id == session_id) {
                    s.on_error(seq);
                    let _ = e;
                }
            }
        }
        if let Some(s) = self.ping_sessions.iter().find(|s| s.id == session_id) {
            let timeout = s.config.timeout;
            ctx.schedule_timer(timeout, timers::id(timers::PING_TIMEOUT, session_id));
        }
        if more {
            let interval = self
                .ping_sessions
                .iter()
                .find(|s| s.id == session_id)
                .map(|s| s.config.interval)
                .unwrap_or(Duration::from_secs(2));
            ctx.schedule_timer(interval, timers::id(timers::PING_SEND, session_id));
        }
    }

    /// Handles a `PING_TIMEOUT` tick: expires stale probes.
    pub fn ping_timeout_tick(&mut self, ctx: &mut NetCtx, session_id: u32) {
        let now = ctx.now();
        let Some(idx) = self.ping_sessions.iter().position(|s| s.id == session_id) else {
            return;
        };
        let (timeout, finished) = {
            let s = &mut self.ping_sessions[idx];
            // Expire probes whose timeout has passed.
            while let Some((seq, sent_at)) = s.oldest_outstanding() {
                if now.as_duration() - sent_at >= s.config.timeout {
                    s.on_timeout(seq);
                } else {
                    break;
                }
            }
            (s.config.timeout, !s.is_running())
        };
        if finished {
            self.finish_ping(ctx, session_id);
        } else {
            // More replies may still arrive; check again shortly.
            ctx.schedule_timer(timeout, timers::id(timers::PING_TIMEOUT, session_id));
        }
    }

    fn finish_ping(&mut self, ctx: &mut NetCtx, session_id: u32) {
        let Some(pos) = self.ping_sessions.iter().position(|s| s.id == session_id) else {
            return;
        };
        let session = self.ping_sessions.remove(pos);
        if let Some(outcome) = session.outcome() {
            ctx.log(
                sund_sim::LogKind::App,
                None,
                format!(
                    "ping {} finished: {}",
                    session.config.dst,
                    session.summary()
                ),
            );
            self.last_ping_outcomes.push((session.config.dst, outcome));
            if self.last_ping_outcomes.len() > 8 {
                self.last_ping_outcomes.remove(0);
            }
        }
    }

    /// The most recent finished outcome for a destination.
    pub fn last_outcome_for(&self, dst: Ipv4Addr) -> Option<&PingOutcome> {
        self.last_ping_outcomes
            .iter()
            .rev()
            .find(|(d, _)| *d == dst)
            .map(|(_, o)| o)
    }

    /// Handles an [`IpStack`] device timer.
    pub fn handle_timer(&mut self, ctx: &mut NetCtx, timer: sund_sim::device::DeviceTimerId) {
        match timer.kind {
            crate::datagram::EXPIRY => self.expire_fragments(ctx),
            crate::tcp::TIMER => self.tcp_tick(ctx),
            crate::nat::TIMER => {
                if let Some(n) = &mut self.nat {
                    n.tick(ctx);
                }
            }
            crate::ospf::TIMER => self.ospf_tick(ctx),
            crate::rip::TIMER => self.rip_tick(ctx),
            crate::ipv6::dhcp::RETRY..=crate::ipv6::dhcp::ROUTER_EXPIRE
            | crate::ipv6::CHECK..=crate::ipv6::INVALIDATE
            | crate::ipv6::DAD
            | crate::ipv6::DISCOVER
            | crate::ipv6::EXPIRE
            | crate::ipv6::RESOLVE
            | crate::ipv6::TIMEOUT => self.timer_v6(ctx, timer),
            timers::ARP_RETRANSMIT => {
                let dst = timers::ip_from_aux(timer.aux);
                self.arp_retransmit_tick(ctx, dst);
            }
            timers::PING_SEND => self.ping_send_tick(ctx, timer.aux),
            timers::PING_TIMEOUT => self.ping_timeout_tick(ctx, timer.aux),
            timers::DHCP_TIMEOUT => self.dhcp_timeout_tick(ctx, timer.aux),
            timers::DNS_TIMEOUT => self.dns_timeout_tick(ctx, timer.aux as u16),
            _ => {}
        }
    }

    fn arp_retransmit_tick(&mut self, ctx: &mut NetCtx, next_hop: Ipv4Addr) {
        let now = ctx.now();
        // Already resolved?
        if self.arp.get(next_hop, now).is_some() {
            return;
        }
        let Some(pending) = self.pending.get_mut(&next_hop) else {
            return;
        };
        if pending.retries >= ARP_MAX_RETRIES {
            // Give up: drop held datagrams and report.
            let count = pending.packets.len();
            let ports: Vec<u16> = pending.packets.iter().map(|p| p.out_iface).collect();
            self.pending.remove(&next_hop);
            for port in ports {
                ctx.log(
                    sund_sim::LogKind::FrameDrop,
                    Some(port),
                    format!(
                        "ARP resolution for {} failed after {} requests; dropped {} held datagram(s)",
                        next_hop,
                        ARP_MAX_RETRIES + 1,
                        count
                    ),
                );
            }
            return;
        }
        pending.retries += 1;
        let iface_idx = pending.packets.front().map(|p| p.out_iface).unwrap_or(0);
        ctx.log(
            sund_sim::LogKind::Info,
            None,
            format!("retransmitting ARP request for {}", next_hop),
        );
        self.send_arp_request(ctx, iface_idx, next_hop);
        ctx.schedule_timer(
            ARP_RETRANSMIT_INTERVAL,
            timers::id(timers::ARP_RETRANSMIT, timers::ip_aux(next_hop)),
        );
    }
}
