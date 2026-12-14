# Architectural Decision Records (condensed)

## ADR-1: Single-threaded, deterministic event loop first

**Decision**: One thread, one scheduler, `(time, seq)` FIFO ordering.
**Rationale**: Reproducibility is the product's foundation — differential
testing against Packet Tracer and activity assessment both require it.
Parallelism can be introduced later behind the same scheduler semantics
(partitioned event execution), but premature parallelism would make
behavior untestable. OS-thread-per-device is explicitly rejected.

## ADR-2: Store-and-forward timing at the fabric level

**Decision**: A frame becomes visible to a receiver only after its full
serialization plus propagation latency; egress queues hold frames while a
direction is busy, with 96-bit-time IFG between frames.
**Rationale**: Gives realistic ordering (switches see whole frames, as real
store-and-forward switches do), produces meaningful latency numbers, and
keeps the model simple. Cut-through switching and half-duplex CSMA/CD are
future models layered on the same fabric.

## ADR-3: One IPv4 kernel for hosts and routers

**Decision**: `IpStack` with a `forwarding` flag; PCs and routers embed it.
**Rationale**: Host and router L3 behavior differ by TTL handling, route
selection, and ICMP generation — all natural parameters of one kernel.
This avoids duplicated ARP/routing code and keeps behavior consistent.

## ADR-4: Configuration IS the IOS interpreter

**Decision**: `.sund` config blocks, `copy run start`, and `reload` all go
through the same parser/handlers as interactive typing.
**Rationale**: One code path cannot drift; loading a topology is itself a
regression test of the CLI. Device state is the single source of truth;
startup configs are snapshots of generated IOS lines.

## ADR-5: Devices are trait objects with downcasting

**Decision**: `Box<dyn Device>` with `as_any()` for typed access by
frontends; the event loop swaps devices out during dispatch.
**Rationale**: Keeps `sund-sim` free of concrete device knowledge (no
circular dependency, extensible device catalogs), while CLI/GUI still get
typed access. The placeholder-swap avoids self-borrow issues without unsafe.

## ADR-6: Events carry frames by value

**Decision**: `SimEvent::FrameArrived { port, frame }` owns its frame.
**Rationale**: Makes snapshots trivial (scheduler snapshot = sorted event
vector) and in-flight frame restoration exact. The cost (a clone on
snapshot) is bounded and rare.

## ADR-7: Compatibility is evidence-driven and honestly reported

**Decision**: `sund-compat` reports what it *observed* (container type,
entropy) and never fakes an import; unsupported features are reported.
**Rationale**: Fabricated compatibility is worse than none. Packet Tracer
containers are encrypted (verified byte-level, see
`docs/compatibility/pkt-format.md`); format mapping will follow RE of the
loader path via Zword.

## ADR-8: Rust 2024 edition, minimal dependencies

**Decision**: No async runtime, no external testing framework, no HTTP
stack in the engine. Direct dependencies: serde/serde_json (persistence),
thiserror (error types), sund crates.
**Rationale**: Simulation determinism and auditability benefit from a small
dependency graph; every dependency is a determinism and maintenance risk.

## ADR-9: GPUI for the frontend, engine decoupled

**Decision**: `sund-gui` uses GPUI 0.3 (crates.io, Zed's framework); the
engine communicates through snapshots, event logs, and `act_on_device`.
**Rationale**: GPUI gives GPU rendering and an immediate-mode model proven
at Zed's scale. The engine remains frontend-agnostic (headless CI, other
frontends later).
