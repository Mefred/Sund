# Sund Architecture Overview

## Goals

1. A deterministic discrete-event network simulation engine, independent of
   any UI, able to run headlessly and faster than real time.
2. Networking behavior that *emerges* from implemented protocols (Ethernet,
   ARP, IPv4, ICMP, …), never from hardcoded connectivity checks.
3. An independent Cisco IOS-compatible CLI bound directly to device state.
4. Packet Tracer interoperability (file formats, behavior) as a progressive,
   honestly-reported compatibility effort.
5. A GPU-accelerated native frontend (GPUI) for editing and observing
   simulations.

## Layering

```text
┌────────────────────────────────────────────────┐
│ sund-gui (GPUI)   sund-cli (headless)          │  frontends
├────────────────────────────────────────────────┤
│ sund-topology   sund-activity   sund-compat    │  documents & interop
├────────────────────────────────────────────────┤
│ sund-ios (interpreter)  sund-devices (models)  │  interaction & behavior
├────────────────────────────────────────────────┤
│ sund-protocols   sund-sim (fabric)             │  protocol machinery
├────────────────────────────────────────────────┤
│ sund-packet (wire formats)   sund-core (kernel)│  foundations
└────────────────────────────────────────────────┘
```

Dependencies point strictly downward. `sund-core` and `sund-packet` have no
networking or UI dependencies. The engine never depends on GPUI.

## The event core (`sund-core`)

* `SimTime` — nanosecond-resolution virtual time (`Duration` since start).
* `Scheduler<E>` — binary-heap scheduler ordered by `(time, seq)`; the
  monotonically increasing sequence makes same-instant events FIFO, which
  is the single rule that makes runs reproducible. Events are cancellable
  in O(1) via a slab + tombstones with sequence recycling.
* `DeterministicRandom` — xoshiro256** seeded via SplitMix64, used only by
  explicit models (media loss). No wall-clock reads anywhere.

## The fabric (`sund-sim`)

`Network` owns devices (`Box<dyn Device>`) and links and drives the loop:

* **Frame transmission**: a frame occupies its link direction for its
  serialization time (`bits / bandwidth`) plus the 96-bit-time interframe
  gap; the receiver sees it after serialization + propagation latency
  (store-and-forward). Queues are per-direction with byte capacity and tail
  drop. `LinkTxDone` events chain back-to-back frames.
* **Device trait**: `handle_frame(ctx, port, frame)` receives *fully
  arrived* frames; `handle_timer` receives device timers. `NetCtx` exposes
  transmit, timer scheduling, logging, and the RNG — nothing else.
* **Dispatch**: the event loop temporarily swaps the receiving device out
  of the node table (a placeholder occupies the slot) so device code and
  context cannot alias; safe and deterministic.
* **Logs and stats**: a ring-buffered event log (TX/RX/drop/learn/ARP/…)
  with virtual timestamps, plus cumulative counters. The log drives the
  GUI timeline, CLI output, and tests.

## Devices (`sund-devices`)

Kernels + devices:

* `IpStack` — one IPv4 kernel for hosts and routers (`forwarding` flag):
  interfaces, ARP cache (lazy 300 s aging, request retransmission, hold
  queue of 8 datagrams per unresolved next hop), longest-prefix routing
  (connected + static), ICMP (echo, unreachables, TTL exceeded), UDP
  service dispatch, and the ping, DHCPv4, and DNS applications driven
  through bounded device timers.
* `SwitchKernel` — per-(VLAN, MAC) learning with aging, ingress VLAN
  classification (access/trunk, 802.1Q tags, native VLAN), flooding within
  the VLAN, and store-and-forward switching latency (~3 µs) modeled with
  device timers.
* `Pc`, `Switch` (2960-style), `Router` (ISR-style) bind kernels to
  simulated hardware with deterministic Sund OUI MACs (`02:53:4e:nn:nn:ii`).

## The CLI (`sund-ios`)

A per-mode command trie with unique-prefix abbreviation, `?` help, tab
completion, and IOS-style errors (caret under the first bad token). Commands
execute against device state through the `CliHost` trait (network + node +
output). Configuration loading (`.sund` files) and `reload` reuse the same
interpreter — one code path, no drift. PCs use a Packet Tracer-style console
(`ipconfig`, DHCP, Windows-format `ping`, `nslookup`); switches/routers use
IOS exec/config modes, including router DHCP pool and static DNS host
configuration.

## Topologies (`.sund`)

`TopologySpec` is declarative: devices (kind + model + config lines) and
links (endpoints + optional bandwidth/latency). Building applies config
through the CLI interpreter. The file is versioned JSON (`format: "sund"`,
`format_version: 1`) with stable serialization, suitable for version
control.

## Determinism guarantees

Same seed + same scenario ⇒ identical event sequence, log, and results on
every platform. Verified by tests that run identical topologies twice and
compare RTTs, event counts, and final virtual time.

## Performance posture

Single-threaded, allocation-conscious, O(log n) scheduling. Current
debug-build numbers: ~500k events/s end-to-end fabric throughput and
~18,800× real-time on the two-PC ping scenario; scheduler push/pop in the
millions of events per second. Release builds and profiling come with the
performance workstream (see `docs/compatibility/roadmap.md`).
