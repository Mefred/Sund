# Compatibility & Development Roadmap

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
4. **STP (802.1D)** 📋: makes multi-switch topologies safe; prerequisite
   for realistic labs.
5. **TCP/UDP stacks + DHCP + DNS** 🔶: UDP service dispatch and DHCPv4/DNS
   applications are implemented on the shared IP stack; full TCP, relays,
   renewal timers, and a dedicated server device remain.
6. **Performance pass** 📋: release-build profiling, allocator tuning,
   snapshot-on-write for GUI undo.

## Phase 3 — Depth

* OSPF (single area first), RSTP, EtherChannel, IPv6/ND, ACLs.
* L3 switch, dedicated server devices (HTTP/FTP/SSH plus richer DHCP/DNS),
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
STP remains necessary before redundant switch paths can be enabled.

## Standing rules

* Every phase ends buildable and tested.
* Compatibility claims require validation; the matrix is updated with
  evidence links.
* No proprietary material in the repository.
