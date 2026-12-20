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
* MTU: 1500 for IP payloads. Fragmentation is not performed; oversized
  datagrams are dropped with a logged reason (see §4).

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
MAC-pair hashing chooses a physical member. STP uses the selected capacity.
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
4096 entry limit. Option 82, IP source guard and ARP inspection are open.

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
  * datagram > egress MTU → dropped, logged (no fragmentation; documented
    gap — "fragmentation needed" ICMP is planned with PMTUD work).
* Hosts: deliver only to own addresses; limited broadcast
  (`255.255.255.255`) is also delivered locally to UDP services and is
  never forwarded.
* UDP: datagrams are decoded and the checksum is verified using the IP
  source/destination. Known service ports (67/68 DHCP, 53 DNS) and active
  client source ports are dispatched; unknown UDP/TCP ports still earn an
  ICMP Port Unreachable (honest on the wire, visible in packet
  inspection).
* TCP: no connection stack yet; datagrams earn an ICMP Port Unreachable.

## 5. ICMP (RFC 792)

* Echo request/reply with id+sequence; replies quote id/seq and payload.
* Destination Unreachable (net/host/port) and Time Exceeded (TTL) generated
  with correct quoting; incoming errors are correlated back to ping
  sessions via the quoted original datagram.
* Checksums verified on receive (RFC 1071).

## 6. Routing

* Connected routes derived from interface addresses (admin distance 0).
* Static routes via `ip route` (distance 1), including default routes
  (0.0.0.0/0).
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
relay and numbered ACLs. Routed physical ports and IPv6 SVIs remain open.

## IPv6 subset

PC and router stacks support one manual IPv6 address per interface and
longest-prefix selection among connected networks and static routes via
on-link next hops. IPv6 forwarding requires its own enable command.
ICMPv6 uses the IPv6 pseudo-header checksum. Routers decrement hop limits
and can return time exceeded and destination unreachable messages.

Neighbor solicitation uses solicited-node multicast and Ethernet address
options. The cache is keyed by interface and IPv6 address. Resolution
retries at one-second intervals for three attempts. Pending resolution
holds at most eight packets per neighbor and 128 neighbors. Up to 1024
learned entries are usable for 30 virtual seconds. Echo probes correlate
addresses, identifier, sequence and payload and time out after four seconds.

Automatic PC addressing uses router solicitations and solicited advertisements
on /64 Ethernet LANs. The PC forms a modified EUI-64 address and runs
[duplicate address detection](https://www.rfc-editor.org/rfc/rfc4862.html#section-5.4)
before installing the global address or default route. One optionless
Neighbor Solicitation from :: targets the solicited-node multicast group.
During the next virtual second a competing probe or an owner's all-nodes
advertisement rejects the candidate. An assigned owner replies without
learning the unspecified source. A conflict requires a fresh request.
An unchanged lease refresh skips the probe. Packet loss can hide conflicts. The simulated router sends
180-second router and valid lifetimes and a 120-second preferred lifetime.
The client renews after 60 seconds. This subset expects the simulator's
source link-layer and prefix option layout and one router. It omits
duplicate detection for manual and link-local addresses,
full neighbor unreachability detection, unsolicited periodic advertisements,
extension headers, fragmentation, DHCPv6 relay and dynamic IPv6 routing.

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
