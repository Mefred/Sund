# Compatibility & Development Roadmap

## Next lab priorities

1. Test mixed spanning-tree boundaries, standby EtherChannel member priorities
   and long LACP timers, and validate routed bundle behavior across reloads.
2. Build on the shared VLAN and routing tests with OSPF area boundaries and inter-area routes,
   DHCPv6 relay, prefix delegation and IPv6 dynamic routing. Exercise faults and recovery.
3. Extend activity authoring to desktop, add revisioned initial states and
   student restrictions, and design an optional independent grader.
4. Grow the clean-room import corpus and measure heterogeneous SBF projects,
   codec fuzz coverage and large canvas latency on lower-memory browsers.

## Phase 1 — Foundation ✅

* Deterministic engine, fabric, wire formats, IPv4/ARP/ICMP, switching.
* PC/Switch/Router models; IOS CLI subset; `.sund` format; headless CLI.
* Milestones: two PCs ping through a switch ✅; cross-subnet ping through
  a router ✅; benchmarks established.

## Phase 2 — Interop foundations (in progress)

1. **Packet Tracer loader RE** ✅: full `.pkt` transport confirmed
   (Twofish-EAX + XOR + `qCompress` + XML) and validated against shipped
   samples; `sund inspect` reports decoded XML metadata honestly.
2. **Partial PT topology import** ✅: decrypted XML is
   parsed into a conservative PC/switch/router subset with per-item
   diagnostics, config filtering, and `sund import` → `.sund`. See
   `pkt-import.md` for exactly what is and is not mapped.
3. **CLI corpus comparison** 📋: harvest PT's IOS responses (controlled
   observation) and align our error/help text.
4. **Layer 2** 🔶 Validate multiple MST regions, non-default native VLAN
   boundaries and independent wire interoperability. Extend multicast snooping
   to source filtering and active queries. Validate additional discovery
   TLVs and DHCP binding transitions. Track individual cases
   in the [switching checklist](layer2-checklist.md).
5. **Transport and addressing** 🔶 Dual-stack TCP and UDP sockets, routed
   fragmentation, PMTU discovery, static ECMP and tracking, dual-stack traces,
   IPv6 SVIs, per-prefix SLAAC lifetimes and both redirect paths have integration
   coverage. TCP negotiates timestamps and tracks duplicate SACKs. IPv6
   sockets support link-local zones and TCP and UDP jumbograms. Urgent
   data stays inline. Small-flight loss tests cover receiver reneging.
   Extend validation to independent endpoint traces and longer loss bursts.
   Next priorities include DHCPv4 renewal and application multicast.
6. **Performance pass** 📋: release-build profiling, allocator tuning,
   snapshot-on-write for GUI undo.

## Phase 3 — Depth

* OSPF summary LSAs and multi-area routing, OSPFv3, DHCPv6 prefix delegation, NAT pools and ICMP error translation.
* Routed switch ports, dedicated server devices (HTTP/FTP/SSH plus richer DHCP/DNS),
  activity evaluation v2 against real state.
* Broaden PT topology import (additional devices/features) only where the
  native simulation can represent them; compatibility regression suite
  with independently created fixtures.

## Graphical milestone — native and browser

Delivered a shared Studio controller, GPUI modules, local WASM worker,
static and standalone web builds, topology editing and file workflows.
The Chromium test builds a routed lab, inspects a frame, reopens the file
and checks reachability. It also compares the demo against native execution.

Next priorities include native end-to-end input automation, matching the
browser's graphical PC forms on desktop, Firefox and WebKit coverage,
transactional startup-config persistence, and larger connected-lab profiling.
The [triangle lab](../../labs/README.md) tests redundant paths and restores.

## Standing rules

* Every phase ends buildable and tested.
* Compatibility claims require validation; the matrix is updated with
  evidence links.
* No proprietary material in the repository.
