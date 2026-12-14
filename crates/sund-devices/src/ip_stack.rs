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
use std::net::Ipv4Addr;
use std::time::Duration;

use sund_core::SimTime;
use sund_packet::arp::ArpPacket;
use sund_packet::ethernet::{EtherType, Frame, DEFAULT_MTU};
use sund_packet::icmp::{
    Icmpv4, CODE_HOST_UNREACHABLE, CODE_NET_UNREACHABLE, CODE_PORT_UNREACHABLE,
    CODE_TTL_EXPIRED, TYPE_DEST_UNREACHABLE, TYPE_ECHO_REPLY, TYPE_ECHO_REQUEST,
    TYPE_TIME_EXCEEDED,
};
use sund_packet::ipv4::{Ipv4Packet, Ipv4Protocol};
use sund_packet::mac::BROADCAST;
use sund_packet::MacAddr;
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
        self.mask.octets().iter().map(|b| b.count_ones() as u8).sum()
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
}

/// Static routes configured on the device (connected routes are derived
/// from interfaces on demand).
#[derive(Default, Clone, Debug)]
pub struct StaticRouteTable {
    routes: Vec<Route>,
}

impl StaticRouteTable {
    /// Adds a static route, replacing an identical (dst, mask, gateway)
    /// entry first.
    pub fn add(&mut self, route: Route) {
        self.routes
            .retain(|r| !(r.dst == route.dst && r.mask == route.mask && r.gateway == route.gateway));
        self.routes.push(route);
        self.routes.sort_by_key(|r| (std::cmp::Reverse(r.prefix_len()), r.distance));
    }

    /// Removes all static routes covering exactly `dst`/`mask`.
    pub fn remove(&mut self, dst: Ipv4Addr, mask: Ipv4Addr) -> usize {
        let before = self.routes.len();
        self.routes.retain(|r| !(r.dst == dst && r.mask == mask));
        before - self.routes.len()
    }

    /// Removes a specific route.
    pub fn remove_exact(&mut self, dst: Ipv4Addr, mask: Ipv4Addr, gw: Option<Ipv4Addr>) -> usize {
        let before = self.routes.len();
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

/// The IPv4 kernel.
#[derive(Clone, Debug)]
pub struct IpStack {
    /// Device identity.
    pub hostname: String,
    /// `true` for routers (forward datagrams between interfaces).
    pub forwarding: bool,
    /// TTL for locally originated traffic.
    pub origin_ttl: u8,
    /// Interfaces, indexed by port index (sparse slots may be unused).
    pub interfaces: Vec<Option<IpInterface>>,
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
    /// IP identification counter for outgoing datagrams.
    ident: u16,
}

/// Formats a duration as whole or fractional seconds ("2 s", "0.5 s").
fn format_secs(d: Duration) -> String {
    if d.as_millis() % 1000 == 0 {
        format!("{} seconds", d.as_secs())
    } else {
        format!("{} seconds", d.as_secs_f64())
    }
}

impl IpStack {
    /// Creates a stack with `num_ports` interface slots (all unset).
    pub fn new(hostname: String, num_ports: u16, forwarding: bool) -> Self {        IpStack {
            hostname,
            forwarding,
            origin_ttl: if forwarding { DEFAULT_TTL } else { HOST_TTL },
            interfaces: (0..num_ports).map(|_| None).collect(),
            arp: ArpCache::default(),
            static_routes: StaticRouteTable::default(),
            pending: HashMap::new(),
            ping_sessions: Vec::new(),
            last_ping_outcomes: Vec::new(),
            ident: 0,
        }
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
        self.interfaces.get_mut(port as usize).and_then(|o| o.as_mut())
    }

    /// Finds the interface whose subnet contains `ip` with an address.
    pub fn interface_for_subnet(&self, ip: Ipv4Addr) -> Option<&IpInterface> {
        self.interfaces
            .iter()
            .flatten()
            .find(|i| i.is_usable() && i.on_subnet(ip))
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
        let mut best: Option<Route> = None;
        for iface in self.interfaces.iter().flatten() {
            if let Some((net, mask)) = iface.network() {
                if iface.is_usable() {
                    let r = Route {
                        dst: net,
                        mask,
                        gateway: None,
                        out_iface: iface.port,
                        kind: RouteKind::Connected,
                        distance: 0,
                    };
                    if r.matches(ip)
                        && best.as_ref().map(|b| {
                            (std::cmp::Reverse(r.prefix_len()), r.distance)
                                > (std::cmp::Reverse(b.prefix_len()), b.distance)
                        })
                        .unwrap_or(true)
                    {
                        best = Some(r);
                    }
                }
            }
        }
        if let Some(s) = self.static_routes.lookup(ip) {
            let better = best.as_ref().map(|b| {
                (std::cmp::Reverse(s.prefix_len()), s.distance)
                    > (std::cmp::Reverse(b.prefix_len()), b.distance)
            });
            if better.unwrap_or(true) {
                best = Some(s.clone());
            }
        }
        best
    }

    /// Whether `ip` belongs to one of this device's interfaces.
    pub fn owns_ip(&self, ip: Ipv4Addr) -> bool {
        self.interfaces.iter().flatten().any(|i| i.ip == Some(ip))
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
        let next_hop = route.gateway.unwrap_or(dst);
        let iface_idx = route.out_iface;
        let iface = self
            .interface(iface_idx)
            .filter(|i| i.is_usable())
            .ok_or(SendError::InterfaceDown)?
            .clone();

        let ttl = self.origin_ttl;
        let mut pkt = Ipv4Packet::new(iface.ip.unwrap(), dst, protocol, payload);
        pkt.ttl = ttl;
        self.ident = self.ident.wrapping_add(1);
        pkt.identification = self.ident;
        let encoded = pkt.encode();

        self.send_via_arp(ctx, iface_idx, next_hop, encoded)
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

        if let Some(entry) = self.arp.get(next_hop, now).copied() {
            let frame = Frame::new(
                entry.mac,
                iface.mac,
                EtherType::Ipv4,
                encoded,
            );
            self.emit(ctx, iface.port, frame);
            return Ok(());
        }

        // Hold the packet and drive ARP resolution.
        let pending = self.pending.entry(next_hop).or_default();
        if pending.packets.len() >= ARP_PENDING_QUEUE_LEN {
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
    fn emit(&mut self, ctx: &mut NetCtx, port: u16, frame: Frame) {
        if let Some(iface) = self.interfaces.get_mut(port as usize).and_then(|o| o.as_mut()) {
            iface.counters.packets_out += 1;
            iface.counters.bytes_out += frame.wire_len() as u64;
        }
        ctx.transmit(port, frame);
    }

    // ------------------------------------------------------------------
    // Receiving
    // ------------------------------------------------------------------

    /// Processes a frame that arrived on `port`. Call this from the
    /// device's `handle_frame`.
    pub fn receive_frame(&mut self, ctx: &mut NetCtx, port: u16, frame: Frame) {
        // Accept frames addressed to this port's MAC, or broadcast.
        let iface_mac = self.interface(port).map(|i| i.mac);
        let Some(my_mac) = iface_mac else {
            return;
        };
        // Count everything the port delivered (before filtering).
        if let Some(iface) = self.interfaces.get_mut(port as usize).and_then(|o| o.as_mut()) {
            iface.counters.packets_in += 1;
            iface.counters.bytes_in += frame.wire_len() as u64;
        }
        if !(frame.dst == my_mac || frame.dst.is_broadcast()) {
            return; // not for us; hosts/routers do not snoop (v1)
        }
        match frame.ethertype {
            EtherType::Arp => {
                if let Ok(arp) = ArpPacket::decode(&frame.payload) {
                    self.receive_arp(ctx, port, arp);
                }
            }
            EtherType::Ipv4 => {
                match Ipv4Packet::decode(&frame.payload) {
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
                }
            }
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

        let is_mine = self.owns_ip(arp.target_ip);
        if arp.is_request() && is_mine {
            // Reply with our address for the target interface.
            let iface = self.interface(port).filter(|i| i.is_usable()).cloned();
            if let Some(iface) = iface {
                // The reply's sender address is the address of *our*
                // interface on the arriving port, which owns target_ip.
                let my_ip = self
                    .interface(port)
                    .and_then(|i| i.ip)
                    .unwrap_or(arp.target_ip);
                let reply = ArpPacket::reply(iface.mac, my_ip, arp.sender_mac, arp.sender_ip);
                let frame = Frame::new(arp.sender_mac, iface.mac, EtherType::Arp, reply.encode());
                ctx.transmit(port, frame);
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
        if self.owns_ip(pkt.dst) {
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
            Ipv4Protocol::Icmp => {
                match Icmpv4::decode(&pkt.payload) {
                    Ok(icmp) => self.receive_icmp(ctx, port, pkt.src, icmp, pkt.ttl),
                    Err(e) => ctx.log(
                        sund_sim::LogKind::Info,
                        Some(port),
                        format!("malformed ICMP from {}: {e}", pkt.src),
                    ),
                }
            }
            Ipv4Protocol::Udp | Ipv4Protocol::Tcp => {
                // No transport layer yet: answer with ICMP port
                // unreachable so behavior is honest on the wire.
                let icmp = Icmpv4::dest_unreachable(CODE_PORT_UNREACHABLE, &pkt.encode());
                let _ = self.send_ipv4(
                    ctx,
                    pkt.src,
                    Ipv4Protocol::Icmp,
                    icmp.encode(),
                );
            }
            other => {
                ctx.log(
                    sund_sim::LogKind::Info,
                    Some(port),
                    format!("ignored IP protocol {} from {}", other, pkt.src),
                );
            }
        }
    }

    fn receive_icmp(&mut self, ctx: &mut NetCtx, port: u16, src: Ipv4Addr, icmp: Icmpv4, pkt_ttl: u8) {
        match icmp.msg_type {
            TYPE_ECHO_REQUEST => {
                if let Some(reply) = icmp.echo_reply_for() {
                    let _ = self.send_ipv4(ctx, src, Ipv4Protocol::Icmp, reply.encode());
                }
            }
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
                            format!("ping reply from {} seq={} rtt {} ms", src, seq, rtt.as_millis()),
                        );
                    }
                }
            }
            TYPE_DEST_UNREACHABLE | TYPE_TIME_EXCEEDED => {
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

        let Some(route) = self.lookup_route(dst) else {
            let icmp = Icmpv4::dest_unreachable(CODE_NET_UNREACHABLE, &original);
            ctx.log(
                sund_sim::LogKind::RouteChange,
                Some(in_port),
                format!("no route to {}, sent destination-unreachable to {}", dst, src),
            );
            let _ = self.send_ipv4(ctx, src, Ipv4Protocol::Icmp, icmp.encode());
            return;
        };
        let out_iface_idx = route.out_iface;
        let Some(out_iface) = self.interface(out_iface_idx).filter(|i| i.is_usable()).cloned()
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

        // MTU check: we do not fragment (DF is set on our traffic anyway).
        let next_hop = route.gateway.unwrap_or(dst);
        let new_pkt_len = 20 + pkt.payload.len();
        if new_pkt_len > DEFAULT_MTU {
            ctx.log(
                sund_sim::LogKind::FrameDrop,
                Some(in_port),
                format!(
                    "cannot forward {}-byte datagram to {}: exceeds MTU (no fragmentation)",
                    new_pkt_len, dst
                ),
            );
            return;
        }

        let encoded = pkt.encode();
        ctx.log(
            sund_sim::LogKind::Info,
            Some(in_port),
            format!(
                "forwarded {} -> {} out {} (ttl now {})",
                src,
                dst,
                out_iface.name,
                pkt.ttl
            ),
        );
        let _ = self.send_via_arp(ctx, out_iface_idx, next_hop, encoded);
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
        let mut id = (self
            .ping_sessions
            .iter()
            .map(|s| s.id)
            .max()
            .unwrap_or(0))
        .wrapping_add(1);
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
            self.last_ping_outcomes
                .push((session.config.dst, outcome));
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
            timers::ARP_RETRANSMIT => {
                let dst = timers::ip_from_aux(timer.aux);
                self.arp_retransmit_tick(ctx, dst);
            }
            timers::PING_SEND => self.ping_send_tick(ctx, timer.aux),
            timers::PING_TIMEOUT => self.ping_timeout_tick(ctx, timer.aux),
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
