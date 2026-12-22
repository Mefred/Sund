# Simulation Engine — Functional Specification

Status: implemented and tested (see test references). This document
specifies observable behavior; deviations are marked.

## 1. Time

* Virtual time starts at `0` and advances only when events fire.
* Resolution: nanoseconds (u64). No floating-point time.
* The engine never reads wall-clock time. Wall time appears only in
  benchmark reporting, never in simulation results.

## 2. Scheduling

* Events are totally ordered by `(time, sequence)`.
* `sequence` is assigned from a monotonically increasing counter, so
  same-instant events fire in scheduling order (FIFO).
* Scheduling an event in the past clamps to the current time (debug builds
  also assert); causality is never violated.
* Events can be cancelled via an opaque handle; cancellation is O(1) and
  idempotent (second cancel reports `false`).
* Sequence numbers are recycled after pop/cancel; recycling preserves FIFO
  order (covered by test `seq_reuse_preserves_fifo`).

## 3. Links

* A link connects exactly two ports. Properties: bandwidth (b/s),
  propagation latency, interframe gap (default 96 bit times), egress queue
  capacity per direction (`queue_capacity_bytes` in JSON and SBF, default 256 KiB, tail drop), reliability
  (1.0 = perfect).
* Serialization time = `ceil(frame_bits / bandwidth)`; on-wire size
  includes the 14-byte Ethernet header (and VLAN tags).
* A frame is delivered to the receiving port at
  `start + serialization + latency` (store-and-forward).
* The direction is busy from `start` until `start + serialization + IFG`;
  the next queued frame starts then (test
  `queued_frames_serialize_back_to_back`).
* Frames queued to a port with no attached link are suppressed and logged
  (not counted as drops — nothing entered a medium).
* Frames in flight when a link is removed are dropped on arrival (counted).
* Media loss (`reliability < 1`) is drawn from the deterministic RNG at
  transmission start and logged.

## 4. Devices

* A device receives a frame only after it fully arrived, and only on ports
  it owns.
* Device timers are `(kind, aux)` pairs scheduled by the device itself;
  kinds are allocated per crate (`sund-devices` documents 1–6).
* Devices run alone: during handling, the node slot holds a placeholder,
  so a device cannot observe its own node table entry mid-mutation.

## 5. Snapshots

* `Network::snapshot()` captures: scheduler events (ordered), link runtime
  state (queues, carrier busy-until), device state (clone), RNG, stats.
* `restore()` returns the simulation to exactly that point; subsequent
  runs are identical to the original continuation (test
  `snapshot_restore_preserves_pending_work`).
* The event log is preserved across restore (history is not rewritten).

## 6. Driving

* `step()` — one event; returns its time (`None` when quiescent).
* `run_until(deadline)` / `run_for(duration)` — process events to a
  virtual deadline.
* `run_quiescent(max_events)` returns false at the event bound. Periodic
  bridge timers keep bridged labs active indefinitely.
* `run_bounded(duration, budget)` stops at either limit. The editors use
  20,000 events per +60s action. Time follows the last event dispatched.
* `run_until_done(budget, predicate)` lets terminal commands follow a
  particular ping, DHCP transaction or DNS query amid periodic traffic.
* Pause/resume is implicit: every call boundary is a pause point.
* Stepping granularity for UIs is one event (`step`) or one virtual
  interval (`run_for`).

## 7. Statistics and logging

* Counters: events processed, frames TX/RX/dropped, bytes TX/RX.
* Log entries: `(time, kind, node, port, text)` with kinds TX, RX, DROP,
  MAC, ARP+/ARP-, ROUTE, IF, TIMER, APP, INFO. Ring-buffered (default
  100,000), chronological iteration, `recent(n)` tail access.
* Frame suppression (no link), queue-full, media loss, and post-disconnect
  arrivals are all distinguishable in the log.
