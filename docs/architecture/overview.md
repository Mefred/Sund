# Sund Architecture Overview

## Goals

1. A deterministic discrete-event network simulation engine, independent of
   any UI, able to run headlessly and faster than real time.
2. Networking behavior that *emerges* from implemented protocols (Ethernet,
   ARP, IPv4, ICMP, …), never from hardcoded connectivity checks.
3. An independent Cisco IOS-compatible CLI bound directly to device state.
4. Packet Tracer interoperability (file formats, behavior) as a progressive,
   honestly-reported compatibility effort.
5. A GPU-accelerated GPUI desktop editor and an offline browser editor
   backed by the same Rust application controller.

## Layering

```text
┌────────────────────────────────────────────────┐
│ sund-gui (GPUI)   sund-web (WASM)   sund-cli   │  frontends
├────────────────────────────────────────────────┤
│ sund-app (shared graphical application state)  │  editor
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

* `IpStack` shares packet processing across hosts, routers, subinterfaces
  and switched virtual interfaces. The stack owns ARP, routing, DHCP,
  DNS and ICMP. It allocates socket tables, IPv6 and datagram state on demand.
  `datagram.rs` handles IPv4 fragmentation, reassembly and quoted PMTU
  feedback. `tcp.rs` owns stream sequence spaces, receive and send queues,
  congestion and virtual retransmission deadlines. The same connection handles
  both families. `tcp/options.rs` handles scaled windows, timestamps and
  duplicate SACK blocks. `tcp/recovery.rs` walks merged ranges relative to
  the oldest unacknowledged byte to estimate data in flight and select repairs.
  IPv6 socket zones identify simulated interfaces and stay off the wire.
  Urgent marks are offsets from the first unacknowledged transmit byte and
  the application read cursor. The receiver logs each advance as an application
  event and keeps the data in the ordinary stream buffer. `tcp/v6.rs` handles IPv6 checksums, closed ports and ICMPv6
  path MTU feedback. `sockets.rs` dispatches
  application datagrams. None of these modules opens an operating system socket.
  The saved configuration reproduces interface and route settings. Live sockets,
  packet queues and learned caches belong to a simulation run.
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

The optional `positions` map stores signed integer coordinates by document
node name. Files without coordinates receive a deterministic grid layout
when opened in Studio. Hostname changes affect IOS prompts independently
of the document keys used for cables.

## Graphical applications

`sund_app::Studio` owns the document, live network, editor history and a
terminal session per node. A structural edit builds a candidate network
before committing the document. Failed edits leave the original network and
undo stack intact. Movement and title changes preserve the live engine.
Structural changes discard transient traffic and preserve surviving nodes'
configuration. Reset rebuilds the current document. The scheduler's own
snapshot API remains available to headless callers.

The fabric notifies bridge endpoints when point-to-point links attach or
detach. Each switch elects a common root or independent VLAN roots from
queued BPDUs. One bridge timer drives LACP, PAgP and static member selection before the tree
instances run. Selected physical members map to a logical representative
for learning, flooding and tree state. Egress hashes the MAC pair onto
one member. Router RIP state owns a separate virtual timer and exchanges
ordinary multicast UDP packets through the same links and ingress ACLs.
Grading advances a private network fork for convergence. The editor accepts redundant switch paths.
[Protocol details](../specifications/networking-l2-l3.md) describe the timing
and limitations. A scheduled arrival records the original link ID, so
immediate port reuse cannot deliver stale frames. Link lookup checks the
direct ID slot and falls back to binary search after removal. Snapshots
include the port map, name index and next link ID as well as device state.

The GPUI window starts one timer at construction. The worker accepts a
single request containing a command or edit and optionally a transferred
file buffer. Rust owns the input and result memory. The worker copies
results before the next call. Terminal selection and completion responses
omit the topology. The browser transforms an SVG group for pan and zoom,
uses Canvas 2D for the minimap, and animates locally with requestAnimationFrame.
The WASM engine reads no browser clocks. Navigation never advances virtual time.

Both editors consume absolute log sequence numbers. Each successful TX
records its actual destination port, wire length and scheduled arrival.
Wire intervals are stretched for visibility by the same Rust function.
Playback presents events in order and can separate simultaneous transmissions
for inspection. A queued ping schedules a real device timer. Each advance
call processes at most 256 scheduler events. Ordinary IOS commands retain
their synchronous completion semantics inside the worker or native process.

## Determinism guarantees

Same seed + same scenario ⇒ identical event sequence, log, and results on
every platform. Verified by tests that run identical topologies twice and
compare RTTs, event counts, and final virtual time. The browser test also
compares the full demo presentation and trace against a native Rust run.

## Performance posture

Single-threaded, allocation-conscious, O(log n) scheduling. Current
debug-build numbers: ~500k events/s end-to-end fabric throughput and
~18,800× real-time on the two-PC ping scenario; scheduler push/pop in the
millions of events per second. Release builds and profiling come with the
performance workstream (see `docs/compatibility/roadmap.md`).

## Campus labs and persistence

Both editors consume stable hardware profiles from sund-topology. Profiles
choose physical layouts on shared kernels. Building a document indexes names
once and resolves endpoints against physical interfaces. An Ethernet router
subinterface is a logical IP stack port with a parent, 802.1Q ID and native
flag. Ingress dispatch selects a logical port before ARP or IPv4 processing.
Egress applies the tag at the physical boundary. Administrative state on the
parent gates connected routes and direct next-hop resolution. Static and
connected candidates share longest-prefix and distance ordering.

Switch ingress checks access security and VLAN membership before forwarding.
Deferred forwarding checks port state again. Trunks classify untagged frames
using their native VLAN and omit its tag on egress.

The [SBF codec](../specifications/sbf.md) and JSON reader both produce
TopologySpec. The optional activity contains weighted typed predicates.
Grading forks the live network once, preserving virtual time and wiring.
Checks run in order on the fork, so earlier probes can warm caches there.
Only progress returns to the document. Saving a lab records configuration
and layout, excluding pending events and transient learned state.

## Routed gateways

Hardware profiles select the multilayer switch kernel through a catalog
capability. VLAN interfaces have dense internal indices separate from
physical ports. IPv4 devices share one forwarding implementation. A switch
drains its stack's output into the bridge forwarding path. The command
registry limits routed operations by hardware and current mode, including
during configuration replay.

PCs, routers and multilayer switches allocate IPv6 state on demand. The fixed header and ICMPv6
codec live in sund-packet. The sund-devices IPv6 module owns routing,
neighbor queues, address lifetimes and echo correlation. Its `routers`
module tracks independent router lifetimes for SLAAC and DHCPv6. Its
`redirect` module validates a better first hop against a recent quote and
the current next hop. `fragments` owns the bounded destination reassembly
queue. Transit packets retain their fragment headers. The IPv6 UDP adapter
shares the IPv4 socket queue and peer filtering implementation and
correlates ICMPv6 feedback before adjusting path MTU. Console and
assessment probes use the same bounded event driver. Activity grading
runs on a fork so acquired neighbor state cannot change the live lab.

### OSPF data flow

The packet crate encodes and validates OSPFv2 messages, Router-LSAs and Network-LSAs.
Database summaries, requests, updates and acknowledgments use the LSA
type, link-state ID and advertising router as a composite key. This keeps
the two advertisements distinct when a DR uses its interface IP as router ID.
The broadcast election runs on the virtual tick. A physical attachment
change restarts discovery for broadcast ports and their VLAN subinterfaces.
The routed IP stack owns process state on routers and multilayer switches.
The process keys adjacencies by logical interface and source IPv4 address.
Each adjacency tracks DD sequence, requests and retransmissions.
A new broadcast flood uses one frame per interface and LSA key. Each peer
retains its own deadline for unicast repair. The backup defers forwarding
to the DR. Point-to-multipoint interfaces use individual unicast deliveries.
A virtual
one-second timer drives neighbor expiry, retries and flooding. SPF results
compete with connected, static and RIP routes in the forwarding lookup.
The activity grader queries that same lookup for protocol and next hop.

### SLAAC address ownership

The `ipv6/slaac.rs` module tracks tentative, preferred and deprecated
addresses independently. A virtual one-second DAD timer installs a candidate
only if its token still matches. Conflicting probes invalidate that candidate
alone. Refreshing a prefix replaces its lifetime tokens, so an old timer
cannot expire a newer lease. Source selection prefers a non-deprecated
address, then an on-link prefix and a longer matching address prefix.
Manual configuration cancels automatic state. The file stores the automatic
request and router settings. Reopening repeats discovery and DAD.

### DHCPv6 lifecycle

The packet crate handles DHCPv6 options inside IPv6 UDP datagrams.
The shared IPv6 stack owns a router pool or PC client. Retry events carry
transaction tokens and lifetime events carry lease generations. A separate
router expiry token controls the learned gateway. The controller uses the
same duplicate detection path as SLAAC. Grading compares the installed
address, client MAC and server identity against an unexpired binding
on the named router in the grading fork.

### NAT state and scheduling

The packet crate validates and rewrites endpoints. A router allocates the
optional NAT state on its IP stack when configured. The forward flow index
and reverse slot index share a deterministic allocation cursor. An ordered
set of (deadline, slot) pairs tracks idle expiry. Refresh replaces the old
pair. The timer handler ignores superseded deadlines and schedules the next
expiry even on an idle network. A new static mapping removes dynamic entries
for that inside host from all three indexes.

Saved projects replay IOS configuration. Dynamic translations belong to
the running simulation. The PAT activity check correlates the grading
fork's ICMP session identifier with a live binding and four replies.

## Layer 2 control plane

Both frontends run the switch kernel through the same virtual clock. Port
configuration survives a save. Peer vectors, negotiated trunks, timers,
learned addresses and selected bundle members are rebuilt by simulation.
A saved exercise can therefore test convergence again after import.

* Physical members exchange LACP or PAgP frames. A selected bundle presents
  one representative to tree election and MAC learning. Only egress chooses
  the physical member. The six policies under `port-channel load-balance`
  hash source, destination or both MAC or IP addresses with a 32-bit
  accumulator on native and WASM targets. IP policies use the corresponding
  MAC fields for non-IP frames. Transport ports do not affect placement.
* The common tree and VLAN trees use the same election and transition code.
  A mixed PVST boundary uses common-tree information on native VLAN 1.
  A blocked boundary must not leak traffic via a forwarding VLAN instance.
  Topology changes invalidate dynamic forwarding entries in affected trees.
* MST configuration includes a name, revision and VLAN map. The configuration
  digest covers the map. Matching regions exchange internal instance records
  in version 3 BPDUs. A mismatch forces common-tree boundary forwarding.
  Unmapped VLANs use instance zero. Changes in MST configuration mode take
  effect immediately. Sund supports up to 64 additional instances.
* DTP derives operational trunk state from local offers and peer messages.
  Dynamic ports age missing offers after 90 virtual seconds. VTP is opt-in.
  A receiver stages ordered subsets after a newer same-domain summary.
  Incomplete updates expire after ten seconds. Only a complete update replaces
  the VLAN database. A client can retain an inactive access VLAN assignment.
* A voice access port accepts untagged data and tagged voice traffic.
  A dot1q-tunnel port assigns its access VLAN as the service VLAN. Enable
  `switchport trunk qinq` on provider trunks and use a non-native service
  VLAN. The outer service tag travels across the provider, leaving the
  customer's inner tag intact at delivery.

See the [validation checklist](../compatibility/layer2-checklist.md) for
scope and the [switching exercises](../../labs/README.md#switching-control-plane)
for reproducible examples.

### Physical and routed forwarding

The topology retains its configured link bandwidth. The live link calculates
an effective serialization rate from the endpoint capabilities, forced
settings and link ceiling. A mismatched pair has zero operational rate.
Half-duplex links contend for a shared carrier as described below.
The lowest explicit switchport MTU applies to the link in both directions.
An unset MTU leaves the existing protocol and queue limits in effect.

Multilayer switches allocate stable IP interface indices across SVIs,
routed ports and logical bundles. A routed frame bypasses MAC learning and
STP. The IP stack resolves the next hop on the logical interface before the
channel hash chooses an active member. Link loss changes operability without
renumbering the bundle or replacing its MAC address.

### Ingress protection and observation

A physical monitor destination cannot originate switched traffic. Local SPAN
copies received frames before classification and successful transmit enqueues
to the analyzer link. The analyzer has its own queue and serialization time.
Discovery agents consume their own Ethernet multicast frames on routers and
switches. CDP refreshes every 60 seconds with a 180-second lifetime. LLDP
uses 30 and 120 seconds. Both are opt-in. Neighbor state expires on the
virtual clock and clears when a cable is removed.

Per-port storm policing precedes MAC learning. DHCP binding checks use
VLAN, client MAC, ingress port, address and lease deadline. Invalid sources
cannot update the forwarding table. Sticky authorization enters the saved
configuration through the shared Studio snapshot. Dynamic secure addresses,
discovery neighbors, rate counters and learned multicast listeners remain
runtime state. Multicast snooping learns query ports for 255 seconds and
listeners for 260 seconds. A leave reduces membership to two seconds unless
refreshed. Unknown groups and link-local control traffic continue to flood.

### Half-duplex Ethernet

A shared link waits one sensing window before committing a transmission. This adds the configured one-way latency, with a one-nanosecond minimum. Competing heads remain queued on collision. Each station draws from the simulation RNG using a 512-bit slot, a window doubling through attempt ten, a 32-bit jam and the configured gap. The sixteenth collision drops that head. Link counters appear on both endpoints in `show interfaces`. A station detecting its peer more than 512 bit times after starting drops the frame without retry. Detection time is computed separately at each endpoint.

### VTP laboratory authentication

Sund peers optionally authenticate an ordered update with HMAC-SHA256.
The key is the exact configured password bytes. Input is the summary
payload at offsets 8 through 63 inclusive followed by each subset from
offset 8 up to its declared 802.3 length, excluding padding. The leftmost
16 result bytes occupy the summary digest field. Receivers verify before
installing any VLAN. A key change clears incomplete updates and preserves
the installed revision. With no key Sund sends and expects a zero field,
preserving earlier labs. This is a Sund-specific profile. Cisco password
interoperability is unsupported.

With TShark installed, run
`cargo test -p sund-devices --lib tshark_decodes -- --ignored` to decode
generated Ethernet frames in a temporary in-memory capture. This checks
the region name, revision, MST instance, VTP version, message codes,
revision and VLAN IDs. It does not test a peer's election or digest logic.

### Multicast leave processing

Per-reporter source deadlines use virtual time. Incremental ALLOW and BLOCK
updates leave unrelated source deadlines unchanged. A leave preserves the
previous forwarding filter during the two-second response interval. The
switch schedules probes by deadline, VLAN and multicast address. Before
transmitting through the bridge it checks that the VLAN exists, a listener
is still leaving and no lower-address querier has taken over. Both IPv4
and IPv6 queries carry Router Alert and use the group's Ethernet address.

### Independent bridge interoperability

On Linux with unprivileged user and network namespaces, Python 3 and
iproute2, run `cargo test -p sund-app --test linux_bridge -- --ignored`.
The peer creates a kernel bridge and veth pair in an isolated namespace.
No physical adapter is connected. For each of STP, RSTP, PVST+, Rapid PVST+
and MST, the kernel offers an 802.1D BPDU. Sund replies through its regular
switch and link path. The test checks Linux elected Sund, raises the
Linux bridge's election preference, then verifies Sund accepts the new
root and recovers after advertisements stop. The peer exercises classic
common-tree fallback only.

### Repeater domains

A cable to an unmanaged hub stores which end is the repeater. When the
carrier timer fires, the network examines the hub's attached ports in
port order. A busy sender defers other stations. Simultaneous contenders
snapshot signal arrival times before any station chooses a retry slot.
The same backoff function handles shared and direct Ethernet. Successful
frames fan out after ingress serialization, with egress propagation,
media loss and MTU checks per spoke. The hub never learns addresses.
The topology builder defaults to one microsecond per spoke. Hubs are
fixed at 100 Mb/s half-duplex and cannot be cascaded.
