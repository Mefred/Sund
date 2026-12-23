# Networking Behavior — L2/L3 Specification (Phase 1)

Status: implemented and tested. Behavior follows public standards (IEEE
802.1D/802.1Q, RFC 826, RFC 791, RFC 792, RFC 1071); deliberate choices and
simplifications are listed per section. Packet Tracer-specific deviations
are noted where known.

## 1. Ethernet

* Ethernet II framing; FCS is not modeled (stripped on ingress, omitted on
  egress), matching common simulation practice.
* Minimum frame size: payloads are zero-padded to 60 bytes (64 with FCS).
  Decoders keep padding (real NICs deliver it); IP strips it via
  total-length.
* 802.1Q tags parsed/encoded in header position; multiple tags supported by
  the format (802.1ad TPIDs not yet distinguished).
* Default network MTU is 1500 bytes. IPv4 accepts 68–1500 and IPv6
  accepts 1280–4294967295 on routed interfaces.

## 2. Switching (802.1D subset)

* Learning: source MAC per (VLAN, MAC) → port, with 300 s aging (lazy
  expiry + periodic sweep), move detection logged.
* Forwarding: known unicast → learned port; unknown unicast, broadcast,
  and multicast flooded within the VLAN (other ports carrying that VLAN).
* VLAN classification on ingress:
  * tagged frame on trunk with VLAN allowed → that VLAN;
  * tagged frame on access port → dropped (logged);
  * untagged on access → access VLAN; untagged on trunk → native VLAN.
* Egress tagging: trunks tag (unless native), access ports strip tags.
* Store-and-forward switching latency ~3 µs (configurable), modeled with
  device timers so ordering stays deterministic.
* The default common spanning tree covers all VLANs. Both endpoints on a
  switch-to-switch cable begin blocked. Non-bridge endpoints are immediate
  edge ports. Shared media remain unsupported.

### Common spanning tree subset

One virtual tick per second drives each connected bridge. Configuration
BPDUs use the reserved group address 01:80:c2:00:00:00, 802.3 length 38,
LLC 42/42/03 and a version-zero priority vector. Frames use ordinary
serialization, delay, queues and loss. Ports consume control traffic even
while blocking. Data can be learned during learning and forwarded only in
forwarding. Deferred sends check the current tree before transmission.

The lowest priority and MAC form the root ID. Candidate paths compare root,
accumulated cost, sender bridge, sender port and local port in order. Default
costs are 100, 19, 4 and 2 for 10 Mb/s, 100 Mb/s, 1 Gb/s and 10 Gb/s.
A root or designated port leaving blocking spends 15 seconds listening and
15 seconds learning. Alternate ports block immediately. The triangle first
enters listening at 1 s, learning at 16 s and forwarding at 31 s.

Sund uses two-way configuration traffic every two seconds plus triggered
updates. A silent peer is held blocked. Message age advances with elapsed
virtual seconds plus a hop, with a 20-second limit. Physical removal drops
the adjacency immediately. Administrative transitions reset both bridge endpoints.
Topology changes flush dynamic entries locally and send notifications
toward the root. The root relays the TC bit down designated paths. This
subset omits TCN acknowledgment and retransmission, configurable timers,
and shared LANs. A VLAN pruned from the common tree can lose connectivity.

### Rapid and per-VLAN modes

Rapid mode uses version 2 BPDUs, role bits, proposal and agreement,
downstream synchronization on root changes and a six-second silence limit.
Classic peers use the delayed transition. Per-VLAN modes carry an originating
VLAN in SNAP control frames and tag non-native traffic. Each active VLAN
has a separate priority vector and forwarding gate. Mixed common/PVST
boundaries, shared segments and full standards interoperability are untested.
Topology changes currently flush dynamic learning across all VLANs.

### EtherChannel and DHCP snooping

Active ports initiate one-second LACP exchanges. Passive ports answer an
active peer. Selection checks echoed actor identity, peer system and key,
local VLAN mode and speed. Missing information expires after three seconds.
One representative per group participates in spanning tree and flooding.
By default MAC-pair hashing chooses a physical member. STP uses the selected capacity.
Two 100 Mb/s members have automatic cost 12, dropping to one member
raises the cost to 19. Two 1 Gb/s members have cost 3. Configured costs
override those defaults. A static group selects connected compatible
ports without verifying the peer. Check both ends before using mode on.

The PAgP simulation follows the [desirable and auto initiation rules](https://www.cisco.com/c/en/us/td/docs/IIOT/switches/ie35xx/sw-config-guide/26-1-1/ie3500-262x-cg/configuring_etherchannels.pdf).
Desirable initiates exchanges and auto waits. Both peers require a
consistent group and echoed identity before distributing frames.
The [public PAgP field reference](https://www.wireshark.org/docs/dfref/p/pagp.html)
informs Sund's simplified advertisement. It uses SNAP 0x0104, a version,
Sund-specific initiation and consistency flags, and local and partner
identities. It uses the simulator's one-second interval and three-second
expiry. Optional TLVs, hardware timing and wire interoperability are
outside this profile.

On selected VLANs, snooping rejects server replies on untrusted ports and
checks client Ethernet identity. Requests correlate to trusted ACKs by
VLAN, client MAC and transaction ID. Pending requests expire after 30
seconds and bindings expire with the advertised lease. Both tables have a
4096 entry limit. Option 82 uses a circuit ID with two big-endian
16-bit fields for VLAN and zero-based ingress port. The simulated server
echoes the option and the inserting switch removes it on trusted replies
bound for clients. IP Source Guard and Dynamic ARP Inspection consult
unexpired bindings. DAI permits ARP probes with unspecified sender IP.
Untrusted DHCP clients cannot supply their own Option 82.

## 3. ARP (RFC 826)

* Requests broadcast; replies unicast to the requester.
* Sender mapping learned/refreshed on *any* ARP packet (request or reply),
  before deciding whether the packet is for us — per RFC 826 packet
  processing.
* Entry timeout 300 s, lazy expiry on use.
* Request retransmission: up to 2 retransmissions, 1 s apart; after that
  the resolution fails and held datagrams are dropped with a log entry.
* Hold queue: up to 8 outgoing datagrams per unresolved next hop
  (Cisco-style "adjacency in progress"), then tail drop.

## 4. IPv4 (RFC 791)

* Header encode/decode with checksum generation and verification;
  options passed through (never generated).
* DF set by default on originated traffic; TTL 255 (routers/origin) /
  128 (hosts, common Windows default).
* Forwarding (routers):
  * TTL ≤ 1 → ICMP Time Exceeded (TTL expired in transit), original header
    + 8 bytes quoted (RFC 792);
  * no route → ICMP Destination Unreachable (network unreachable);
  * egress interface down → Destination Unreachable (host unreachable);
  * oversized datagrams without DF are fragmented or refragmented at
    eight-byte boundaries. IPv4 options prevent fragmentation. DF causes
    ICMP type 3 code 4 with the outgoing MTU. Quoted recent transmissions
    can reduce a destination's cached PMTU for 600 virtual seconds
    ([RFC 1191](https://www.rfc-editor.org/rfc/rfc1191.html)).
* Reassembly accepts out-of-order fragments and exact duplicates. Conflicting
  overlaps invalidate the assembly. The stack keeps up to 32 assemblies with
  a 30-second virtual timeout.
* Hosts: deliver only to own addresses; limited broadcast
  (`255.255.255.255`) is also delivered locally to UDP services and is
  never forwarded.
### Transport sockets

Applications use nonblocking methods on the simulated `IpStack`. Advance
the network between writes and reads. The [integration tests](../../crates/sund-devices/tests/transport.rs)
show both endpoints of a routed connection.

* `udp_bind` accepts a local IPv4 address or wildcard and assigns an ephemeral
  port for port zero. `udp_connect` sets or clears a peer filter.
  `udp_send_to`, `udp_recv_from` and `udp_close` preserve datagram boundaries.
  `udp_echo` installs a simulated port 7 responder. DNS, DHCP and RIP reserve
  their service ports. Application sends support unicast.
* IPv6 applications use `udp6_bind`, `udp6_connect`, `udp6_send_to`,
  `udp6_recv_from`, `udp6_close` and `udp6_echo` with `SocketAddrV6`.
  Bind a global address or `[::]:0` for an ephemeral wildcard socket.
  Ports 546 and 547 are reserved for DHCPv6. Application peers must use
  unicast addresses with zero flow information. IPv6 UDP checksums are mandatory.
  For both TCP and UDP, use `ipv6::endpoint_on(port_index, ip, port)`
  for a [link-local zone](https://www.rfc-editor.org/rfc/rfc4007.html).
  The scope ID is the local logical interface index plus one. Global
  addresses use zero. A received peer carries the receiving node's zone.
  The selected interface must be operational with a preferred link-local address.
* `udp6_take_error` consumes the last asynchronous ICMPv6 error. The
  receiver compares quoted addresses and UDP headers against up to 128
  sends from the last 60 virtual seconds. A matching Packet Too Big
  can lower the cached path MTU for 600 seconds. An oversized send fails
  locally until the application reduces its datagram size or the entry
  expires. In the [IPv6 UDP test](../../crates/sund-app/tests/ipv6.rs)
  a 1280-byte path allows 1232 payload bytes after IPv6 and UDP headers.
* `tcp_listen`, `tcp_accept` and `tcp_connect` manage IPv4 endpoints.
  For IPv6 use `tcp6_listen`, `tcp6_accept` and `tcp6_connect` with
  `SocketAddrV6`. The same port can have one wildcard listener per family.
  Both families share `tcp_unlisten`, `tcp_status`, `tcp_read`, `tcp_write`
  and `tcp_shutdown`.
  Each stack allows 256 streams. Receive and transmit capacities are 128 KiB
  and 256 KiB per stream. ACKs advance the byte sequence, and the smaller
  of the receive window and congestion window bounds new transmissions.
* The [TCP](https://www.rfc-editor.org/rfc/rfc9293.html) subset supports
  simultaneous open and close, resets, half-close and 120 seconds of TIME-WAIT.
  Loss drives fast retransmission or timeout, with simplified slow start
  and congestion avoidance ([RFC 5681](https://www.rfc-editor.org/rfc/rfc5681.html)).
  Unambiguous first-flight samples update smoothed RTT and variation.
  Retransmission backs off from a one-second minimum up to 64 seconds
  ([RFC 6298](https://www.rfc-editor.org/rfc/rfc6298.html)).
  Classic Reno inflates the window during fast recovery and deflates it on the
  next advancing ACK when no selective holes remain.
* [Window scaling](https://www.rfc-editor.org/rfc/rfc7323.html) is negotiated
  on SYN. SYN windows stay unscaled. Sund advertises shift 2 and clamps peer
  shifts at 14. A peer without this option uses a 16-bit window.
* [Selective ACKs](https://www.rfc-editor.org/rfc/rfc2018.html) report up to
  four merged ranges, most recent first. The sender retains up to 128 ranges
  relative to the first unacknowledged byte. Negotiated timestamps leave
  room for three ranges. A [DSACK](https://www.rfc-editor.org/rfc/rfc2883.html)
  reports a duplicate range first. The sender counts these reports separately.
  They do not undo congestion control decisions.
* [SACK recovery](https://www.rfc-editor.org/rfc/rfc6675.html) uses newly
  acknowledged ranges for limited transmit. The pipe estimate counts unsacked
  originals still considered in flight and retransmitted copies. The sender
  prioritizes inferred losses, new data, then suspected holes. ACK progress
  can permit a single rescue retransmission. Only cumulative ACKs free bytes.
  Timeout resets the scoreboard and guards against premature reentry.
  The [recovery tests](../../crates/sund-devices/src/tcp/recovery.rs) compare
  loss and pipe estimates with a bytewise reference across 2,048 possible
  12-byte scoreboards and 13 retransmission positions. They exercise all
  256 loss masks in an eight-segment flight twice, once with the receiver
  discarding its buffered out-of-order data before repair.
* [Timestamps](https://www.rfc-editor.org/rfc/rfc7323.html) use wrapping
  virtual milliseconds. Echoes sample RTT on advancing ACKs. Protection
  against wrapped sequences (PAWS) rejects older timestamps until the
  24-day idle limit. `tcp_status` exposes negotiation, DSACK count,
  recovery state and selectively acknowledged bytes. IPv6 Packet Too Big
  feedback must quote a sequence in flight before
  reducing the MSS and triggering resegmentation.
* [TCP urgent data](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.8.5)
  stays inline. `tcp_write_urgent` marks the end of the accepted bytes. If
  a write is short, the caller can submit the remainder with another urgent
  write. An advancing pointer generates an application event and increments
  `tcp_status().urgent_events`. The `urgent_remaining` field measures the
  distance from the read cursor to the mark, including missing bytes.
  `tcp_read` stops at the mark even when ordinary data follows in the queue.
  The offset counts up to the first byte after the urgent data.
  For IPv6, 65535 indicates the end of the segment. The sender splits a
  segment if that sentinel would otherwise mark ordinary bytes as urgent.

## 5. ICMP (RFC 792)

* Echo request/reply with id+sequence; replies quote id/seq and payload.
* Destination Unreachable (net/host/port) and Time Exceeded (TTL) generated
  with correct quoting; incoming errors are correlated back to ping
  sessions via the quoted original datagram.
* Checksums verified on receive (RFC 1071).

## 6. Routing

* Connected routes derived from interface addresses (admin distance 0).
* Static routes via `ip route` (distance 1), including default routes
  (0.0.0.0/0). Recursive next-hop resolution excludes the default
  route and bounds depth and work. Equal-cost static routes share flows by
  IPv4 source and destination. Interface tracking checks administrative
  state and cable presence, without testing remote reachability.
* Lookup: longest prefix match, then lowest administrative distance.
  Verified with connected, static and RIP routes. RIPv2 sends up to 25
  entries per UDP/520 response to 224.0.0.9 with TTL 1. The process uses
  one-second ticks, 30-second periodic updates, triggered changes, poison
  reverse, a 180-second invalid timer and 120 seconds of withdrawal
  advertisements. A stable next-hop and port tie break chooses one route
  per prefix at distance 120. Up to 4096 learned prefixes are retained.
  Only version 2 multicast responses with zero next-hop fields are supported.
  Requests, authentication, automatic summarization and ECMP remain open.
* PCs use a default gateway (static default route).

## 7. DHCPv4 and DNS applications

These applications live on the shared IPv4 stack, so a router can be both
the L3 gateway and the DHCP/DNS server. There is no separate server device
model yet.

### DHCPv4 (RFC 2131 subset)

* Client starts on an administratively up but unnumbered interface with
  source `0.0.0.0`, destination `255.255.255.255`, and L2 broadcast.
* Full DISCOVER → OFFER → REQUEST → ACK exchange is implemented on the
  wire; OFFER/REQUEST include requested IP and server identifier. NAK is
  handled as a failed attempt.
* Client retries a bounded number of times at 2 s virtual time and then
  records a failure; no renewal/expiration timers are scheduled, so the
  simulation still reaches quiescence. Lease expiry is lazy in the server
  pool.
* On ACK the client applies the address and mask, installs the advertised
  default router as a static default route, and records DNS servers.
* Server pools advertise network/mask, default router, DNS servers, and
  lease time. DISCOVER reserves idempotently, REQUEST commits the binding,
  and RELEASE/DECLINE remove it. Pool generation skips the server's own
  interface addresses in the subnet.

A configured ingress helper sets giaddr and forwards client requests to
one server by unicast. The server needs a matching pool and a route back.
The relay checks the server and broadcasts the response on the client LAN.

### DNS (UDP/53, `A` records)

* Clients send one UDP query with a deterministic transaction ID and a
  deterministic local source port, then wait up to 2 s virtual time.
* Servers answer from a static authoritative zone with `A` records, or
  return NXDOMAIN for unknown names in the class/type form used by the
  query. A stack with an empty zone silently ignores queries.
* Responses are correlated by transaction ID, source port, and echoed
  question; malformed/mismatched responses are ignored. Timeouts and
  NXDOMAIN are recorded as explicit outcomes.

## 8. Packet Tracer behavioral notes (observed)

* Packet Tracer's ping (5 probes, 2 s interval, 2 s timeout) matches our
  IOS profile; its PC ping uses the Windows output format, which Sund
  reproduces on PC consoles.
* PT holds one packet during ARP resolution rather than dropping the first
  ping; Sund's hold-queue reproduces the observable behavior (first ping
  succeeds without retry).

## 8. Test coverage map

| Behavior | Test |
|---|---|
| Two PCs ping through switch | `sund-devices/tests/two_pcs_through_switch.rs` |
| Determinism (identical replay) | same file |
| Unknown destination → ARP failure, no fake success | same file |
| Disconnected cable → timeouts | same file |
| Cross-subnet ping via router + TTL decrement | `tests/two_subnets_through_router.rs` |
| No route → ICMP unreachable per probe | same file |
| Longest-prefix with static + connected | same file |
| DHCP DORA through a switch, pool commit, MAC learning | `sund-devices/tests/dhcp_dns_through_switch.rs` |
| DNS A resolution, NXDOMAIN, server timeout | same file |
| Failed DHCP still reaches quiescence | same file |
| DHCP/DNS console setup and running-config round-trip | `sund-ios/tests/dhcp_dns_cli.rs` |
| Wire formats & checksums | `sund-packet` unit tests |
| Scheduler ordering/cancel/snapshot | `sund-core` unit tests |
| Fabric timing/queueing/snapshot/disconnect | `sund-sim` unit tests |

## Multilayer forwarding

The 3560, 3650 and generic L3 switch profiles allocate an IPv4 stack. An SVI
is operational when administratively enabled, its VLAN exists and at least
one connected, enabled member forwards that VLAN. State is recomputed on
local delivery, stack timers and verification. The check uses cable presence
and local forwarding state. It cannot detect every remote carrier fault.

Ingress VLAN classification, port security, spanning tree and MAC learning
precede SVI delivery. The stack consumes frames addressed to its local MAC
and receives a copy of broadcasts and RIP multicast. Locally emitted frames
return to the VLAN forwarding database, trunk policy and deferred egress
queue. This supports IPv4 echo, connected and static routes, RIPv2, DHCP
relay and numbered ACLs. Routed physical ports and bundles share this stack
and bypass VLAN classification. See the [forwarding architecture](../architecture/overview.md#physical-and-routed-forwarding).

## IPv6 subset

PCs support a manual address or multiple SLAAC addresses. Routers and multilayer switches support
multiple addresses per routed interface, including subinterfaces and SVIs.
The stack uses longest-prefix selection among connected networks and static routes via
on-link next hops. A configured interface scopes link-local next hops. IPv6 forwarding requires its own enable command.
ICMPv6 uses the IPv6 pseudo-header checksum. Routers decrement hop limits
and can return time exceeded, unreachable and packet-too-big messages.
Unknown next headers can trigger parameter problem with pointer 6.
Probes correlate quoted source, destination and echo identifiers under
the fixed-header subset of [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443.html).

Neighbor solicitation uses solicited-node multicast and Ethernet address
options. The cache is keyed by interface and IPv6 address. Resolution
retries at one-second intervals for three attempts. Pending resolution
holds eight ordinary packets per neighbor and 128 neighbors. Fragment
trains may use up to 64 slots per neighbor to accommodate a maximum datagram. Up to 1024
learned entries remain reachable for 30 virtual seconds. First use after
expiry starts a five-second delay, then three unicast probes at one-second
intervals before eviction ([RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.html)). Echo probes correlate
addresses, identifier, sequence and payload and time out after four seconds.

Manual addresses and generated link-local addresses use one-second DAD
on active interfaces. Automatic PC addressing uses router solicitations and advertisements
on /64 Ethernet LANs. The PC forms a modified EUI-64 address and runs
[duplicate address detection](https://www.rfc-editor.org/rfc/rfc4862.html#section-5.4)
before installing the global address or default route. One optionless
Neighbor Solicitation from :: targets the solicited-node multicast group.
During the next virtual second a competing probe or an owner's all-nodes
advertisement rejects the candidate. An assigned owner replies without
learning the unspecified source. A conflict requires a fresh request.
An unchanged lease refresh skips the probe. Packet loss can hide conflicts.
Each advertised /64 has its own valid and preferred lifetime, defaulting
to 180 and 120 seconds. Router lifetime defaults to 180 seconds. The host
tracks up to 32 SLAAC addresses and 32 routers. A deprecated address remains
usable until expiry. A preferred address takes precedence for new traffic.
Lifetime reductions use the unauthenticated advertisement protection in
[RFC 4862 section 5.5.3](https://www.rfc-editor.org/rfc/rfc4862.html#section-5.5.3).
Periodic multicast is opt-in at intervals of 4–1800 seconds. Suppression
blocks solicited and periodic advertisements. Router withdrawal, expiry or
unicast probe failure selects a remaining eligible router without clearing
the host address. A zero router lifetime removes only the sender.

### Redirects and fragmentation

A router forwarding back onto the ingress LAN can recommend the on-link
destination or a better link-local next hop. A host checks the hop limit,
source, interface, neighbor MAC and current route. It compares the quoted
addresses, next header, length and first eight payload bytes with up to
128 transmissions from the last 60 seconds. Temporary paths expire after
600 seconds or on neighbor failure. File replay omits this learned state.

Use `udp6_send_fragmented` to allow source fragmentation for payloads
through 65,527 bytes. The normal `udp6_send_to` reports oversize errors.
The source uses a conservative 1280-byte MTU for fragment trains.
Transit routers forward each fragment independently and return Packet
Too Big on MTU failure. Destination reassembly uses the source, destination
and identification. At most 32 assemblies with 2048 pieces each are kept
for 60 seconds. Overlap invalidates the assembly. Atomic fragments bypass
the queue. Timeout generates ICMPv6 Time Exceeded code 1 when fragment zero
is available. The decoder walks bounded Hop-by-Hop and Destination Options
around a Fragment header and rejects fragmented Neighbor Discovery.
See [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200.html),
[RFC 5722](https://www.rfc-editor.org/rfc/rfc5722.html) and
[RFC 6980](https://www.rfc-editor.org/rfc/rfc6980.html).

Sund sends [IPv6 jumbograms](https://www.rfc-editor.org/rfc/rfc2675.html)
with an eight-byte Hop-by-Hop header containing the Jumbo Payload option.
UDP payloads above 65,527 bytes use zero IPv6 and UDP length fields.
The checksum includes the full 32-bit transport length. Both UDP send
methods require the entire jumbogram to fit the path. The 32-bit Jumbo
Payload length excludes the 40-byte IPv6 base header. The decoder requires
the full advertised payload before copying it. Actual sizes are constrained
by contiguous host memory, interface MTUs and link queues. The default
256 KiB link queue must accommodate the frame including link headers.
Set `queue_capacity_bytes` on each topology link for larger packets.
An empty UDP socket can accept one datagram exceeding its usual 256 KiB
queue budget. It must be read before another datagram can be queued.
The decoder checks option alignment, uniqueness and
length, preserves additional Hop-by-Hop options across forwarding and
rejects fragment headers in the jumbo chain.

IPv6 TCP treats an advertised MSS of 65535 as unconstrained by the peer.
The path MTU, TCP options, receive window and congestion window still
bound transmissions. Jumbo segments reserve eight bytes for the extra
header. A matching ICMPv6 Packet Too Big can trigger resegmentation even
when the new path MTU exceeds 65535. The [jumbo urgent pointer rules](https://www.rfc-editor.org/rfc/rfc2675.html#section-5.2)
also apply when retransmission changes the segment boundaries.

IPsec, general routing headers, DHCPv6 relay and dynamic
IPv6 routing remain open.

### Single-area OSPFv2

Sund implements a single-area subset of [RFC 2328](https://www.rfc-editor.org/rfc/rfc2328.html).
Interfaces default to point-to-point with a single peer. In explicit
point-to-multipoint mode, each Hello lists all known peers on that port.
Subsequent exchanges use unicast over ARP. Each Full peer contributes a
separate link and the local transit address contributes a zero-cost /32 stub.
Configure the same mode on every router sharing the transit subnet.
IPv4 protocol 89 carries multicast Hellos, Database Descriptions, Link
State Requests, single-LSA updates and acknowledgments. Hello and dead intervals default to 10 and
40 virtual seconds. The sender puts both configured intervals in each
Hello. A mismatch is logged and discarded before discovery or renewal.
A one-second process tick evaluates each neighbor against the local
interface dead interval. The exchange stall timeout is independent. After bidirectional Hellos, the higher router ID
controls the exchange sequence. Peers compare up to 72 LSA
headers per description and request missing or newer sequences in
batches of up to 121. Only Full neighbors exchange databases.
The responder repeats its last answer when a duplicate poll arrives.
An exchange with no progress for 40 seconds restarts neighbor discovery. Retransmission uses five seconds, refresh uses 1800
seconds and expiry uses 3600 seconds. SPF requires reciprocal links
and selects a single path. The database limit is 512 learned LSAs and the
process supports up to 59 active interfaces and 59 total neighbors.

In broadcast mode, eligible routers wait one dead interval or until an
existing backup or lone DR announces itself. Selection favors declared
incumbents, then higher interface priority and higher router ID. Priority
zero routers cannot lead. Each DR or BDR forms a Full adjacency with every
bidirectional peer. Other pairs stay at 2-Way. The DR originates a Type 2
Network-LSA containing its own ID and the IDs of Full peers. A router
advertises a transit link once it has a Full adjacency to the DR, or is
the DR with a Full peer. SPF checks transit membership in both directions
and uses the destination router's interface address as the direct next hop.

Broadcast Hellos use 224.0.0.5 (AllSPFRouters). For a new flood, ordinary
routers send to 224.0.0.6 (AllDRouters). Only the DR and backup accept
this group. The DR repeats the update on 224.0.0.5. Leaders use that
group for their own floods. The backup defers retransmission to allow
the DR to deliver the update first. The corresponding Ethernet groups
are 01:00:5e:00:00:05 and 01:00:5e:00:00:06.

Sund implements a subset of [RFC 2328 section 13](https://www.rfc-editor.org/rfc/rfc2328.html#section-13).
The next process tick sends delayed acknowledgments for new AllSPFRouters
updates. A matching incoming LSA can implicitly acknowledge a pending
transmission. The backup explicitly acknowledges the DR's repeat.
Database exchange, direct acknowledgments and five-second targeted retries
use unicast over ARP. Each update or acknowledgment carries one LSA or
header. After a partition merge, an initial database description can
restart a one-sided adjacency without waiting for the stall timer.

Authentication, other LSA types, variable MTU negotiation, multiple areas
and ECMP remain unsupported.

### Stateful DHCPv6 on Ethernet

Sund implements a direct-link subset of [RFC 9915](https://www.rfc-editor.org/rfc/rfc9915.html).
The PC sends checksummed UDP from port 546 to ff02::1:2 port 547.
The router unicasts its answers to the client's link-local address.
Messages use a 24-bit transaction ID, Ethernet DUID-LL identifiers and
one non-temporary identity association (IA_NA). The client checks the
transaction, IAID, client identity and selected server. The service
supports one named /64 pool on one interface with a matching prefix.

The simulator reserves offers for 30 virtual seconds. It allocates
the lowest available host number from hexadecimal 100 through 4ff,
skipping the interface address and quarantined or occupied addresses.
A Reply grants 120 seconds of validity, with renewal at 60 seconds,
rebinding at 96 and a preferred lifetime of 100. Retry delays double
from one second to a 32-second cap. The client runs duplicate address
detection before first use. A Decline quarantines the address for 600
seconds and restarts acquisition. Expired leases disappear from binding
output and are reclaimed at the next server exchange.

The PC requests router advertisements independently. After three unanswered
solicitations it retries discovery after 60 virtual seconds. An address can
work on-link without a gateway. Only a matching advertised prefix and
a live router lifetime install the default route. The simulator uses
a fixed /64 and does not implement general DHCPv6 options, relay,
prefix delegation, multiple server selection, Release, or separate
preferred-address selection. Timers and retry limits are lab defaults.

### IPv4 inside source translation

Sund implements a subset of [traditional NAT](https://www.rfc-editor.org/rfc/rfc3022.html)
on routers. An inside packet routed to an outside interface uses a static
mapping first. Otherwise, a permit in the configured numbered ACL selects
overload on the named egress interface. A deny or missing permit leaves
the source unchanged. Use a separate interface ACL to block traffic.
Ingress ACLs see the packet as received. Egress ACLs see translated addresses.

Return traffic undergoes destination translation before local delivery and
route selection. A translated destination needs an inside route. An outside
interface answers ARP for on-link static aliases. Dynamic replies must match
the global address, translated port or echo identifier, protocol, peer
address and remote port. Sund validates transport checksums before rewriting
ICMP echo, UDP and TCP and preserves disabled IPv4 UDP checksums.

The router shares 8,192 slots (40000–48191) across protocols. Exhaustion
drops selected packets with a trace reason. Idle limits in virtual seconds
are 60 for ICMP, 120 for UDP and 300 for TCP. TCP translation operates
on segments without connection tracking. No address pools, port forwarding,
hairpinning, fragment translation or translation of ICMP error quotations.

### Shared Ethernet lab

The [hub lab](../../labs/hub.sund) connects three PCs to profile 30, an
unmanaged eight-port 100 Mb/s half-duplex repeater. It participates in
one collision domain. The scheduler compares waiting transmitters before
committing delivery, backs off colliding stations and repeats a successful
frame to every other compatible port without consulting the destination MAC.
An egress spoke adds propagation delay without another serialization delay.
A hub has no terminal or configuration. Cascading hubs is unsupported.
Spokes default to one microsecond each. Use equal cable delays for contention experiments. Each spoke estimates
the sensing window as twice its own delay.
