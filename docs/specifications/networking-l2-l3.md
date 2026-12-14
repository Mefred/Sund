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
* **Not yet**: STP/RSTP, EtherChannel, multicast optimization. Without
  STP, looped topologies reproduce real broadcast storms; `run_quiescent`
  bounds detect non-termination. Do not build loops yet.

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
* Hosts: deliver only to own addresses; non-IP or foreign frames ignored.
* UDP/TCP delivered locally: no transport stack yet; a TCP/UDP datagram
  addressed to us earns an ICMP Port Unreachable (honest on the wire,
  visible in packet inspection).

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
  Verified with mixed connected+static tables.
* PCs use a default gateway (static default route).

## 7. Packet Tracer behavioral notes (observed)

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
| Wire formats & checksums | `sund-packet` unit tests |
| Scheduler ordering/cancel/snapshot | `sund-core` unit tests |
| Fabric timing/queueing/snapshot/disconnect | `sund-sim` unit tests |
