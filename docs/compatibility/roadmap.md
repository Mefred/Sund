# Compatibility & Development Roadmap

## Phase 1 (this session) — Foundation ✅

* Deterministic engine, fabric, wire formats, IPv4/ARP/ICMP, switching.
* PC/Switch/Router models; IOS CLI subset; `.sund` format; headless CLI.
* Milestones: two PCs ping through a switch ✅; cross-subnet ping through
  a router ✅; ~60 tests; benchmarks established.

## Phase 2 — Interop foundations (next)

1. **Packet Tracer loader RE**: locate the `.pkt` open path via Zword
   (strings → callers → decryption). Deliver: container reader + honest
   import report v2.
2. **CLI corpus comparison**: harvest PT's IOS responses (controlled
   observation) and align our error/help text.
3. **STP (802.1D)**: makes multi-switch topologies safe; prerequisite for
   realistic labs.
4. **TCP/UDP stacks + DHCP + DNS**: real transport, server devices.
5. **Performance pass**: release-build profiling, allocator tuning,
   snapshot-on-write for GUI undo.

## Phase 3 — Depth

* OSPF (single area first), RSTP, EtherChannel, IPv6/ND, ACLs.
* L3 switch, server devices, activity evaluation v2 against real state.
* PT topology import for supported features; compatibility regression
  suite with independently created fixtures.

## Phase 4 — Frontend maturity

* GPUI editor: canvas (pan/zoom), device palette, cable tool, inspectors,
  per-device consoles, timeline/event inspection, packet animation,
  command palette, themes.

## Standing rules

* Every phase ends buildable and tested.
* Compatibility claims require validation; the matrix is updated with
  evidence links.
* No proprietary material in the repository.
