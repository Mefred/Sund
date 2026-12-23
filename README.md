# Sund

Sund is an open-source network simulation platform written in Rust with
native GPUI and local WebAssembly frontends. It independently reimplements the functionality of Cisco
Packet Tracer, with the long-term goal of extensive functional and
file-format compatibility — while being substantially more modern,
performant, extensible, and maintainable.

## Switching labs

Start with [Routed campus uplinks](labs/routed-bundle.sund) for dual-stack
EtherChannel or [Guarded classroom](labs/guarded.sund) for LLDP, DHCP
snooping and access-port protection. Both labs are in the native and browser menus.

Try [Shared Ethernet](labs/hub.sund) to trace unicast repetition across a hub.

Try [Root Guard and PortFast](labs/guards.sund), [MST path sharing](labs/mst.sund)
and [DTP and VTP](labs/trunk.sund). Diagnose a [VTP password fault](labs/vtp-auth.sund)
for a graded troubleshooting exercise. See the
[walkthroughs](labs/README.md#switching-control-plane) and
[Layer 2 checklist](docs/compatibility/layer2-checklist.md).

## Status

Build a lab in the browser or on the desktop, configure the devices through
their consoles, then inspect traffic as it crosses the links. Sund implements
Ethernet switching, ARP, IPv4 routing, ICMP, dual-stack TCP and UDP sockets, DHCPv4
and DNS. Try [Campus core](labs/svi.sund) for IPv4 inter-VLAN routing
or [IPv6 branch](labs/ipv6.sund) for neighbor discovery, static routing
and SLAAC with duplicate address detection. In the [DHCPv6 lab](labs/dhcp6.sund),
configure a server pool, inspect lease renewal and recover from an outage.
After enabling routing in IPv6 branch, try `tracert 2001:db8:2::10` from PC0.
Use [console diagnostics](docs/specifications/ios-cli.md#packet-diagnostics)
to vary probe sizes, trace hops and check duplicate addresses. The
[transport labs](crates/sund-devices/tests/transport.rs) exercise stream
backpressure, link loss and fragmentation through the Rust socket API.
The [IPv6 integration tests](crates/sund-app/tests/ipv6.rs) cover link-local
TCP and UDP on multihomed routers, a 1,048,577-byte UDP echo and an urgent
TCP write that crosses a path MTU change.
For a packet-level walkthrough, try the [dual-stack transport and SLAAC
exercises](labs/README.md#ipv6-transport-and-address-lifetimes).

In the [NAT lab](labs/nat.sund), share one outside IPv4 address between two PCs,
then publish one PC through a static mapping.
Try [OSPF shared transit](labs/multipoint.sund) to connect three routers
over one switch and observe route withdrawal after a link failure.
In [OSPF broadcast election](labs/broadcast.sund), elect a designated
router and test backup takeover without routing user traffic through the DR.
The [partition recovery lab](labs/partition.sund) lets you split a switched
network and watch the two OSPF elections reconcile after reconnection.
See the [graded lab instructions](labs/README.md).
The [campus labs](crates/sund-app/tests/campus.rs) exercise access and
trunk VLANs, router-on-a-stick, floating static routes and dynamic port security.
See the [compatibility matrix](docs/compatibility/matrix.md) for limits.

![Sund in Chromium showing a four-device routed lab and successful ping](docs/studio.png)

## Try a redundant switch network

The [Redundant campus exercise](labs/README.md) includes a three-switch
triangle and two PCs. Elect a root bridge, inspect configuration BPDUs,
take down an uplink and verify recovery. Use **+60s** to fast-forward
periodic protocol events, or step through the trace. The default common
tree shares one forwarding topology across VLANs. Switches also support
point-to-point rapid and per-VLAN modes. Try the [network labs](labs/README.md)
for [LACP member failure](labs/bundle.sund), [PAgP negotiation](labs/pagp.sund), DHCP snooping, RIPv2 route withdrawal and [single-area OSPF](labs/ospf.sund). Each
runs locally in the desktop and browser terminals.

## Build and grade a lab

Choose hardware from the shared catalog, configure it through the terminal,
then use **Activity** in the browser to attach weighted checks and hints.
Both editors can grade the saved lab. Save as readable JSON (`.sund`) or
[compact binary](docs/specifications/sbf.md) (`.sbf`). Local checks and
scores are visible and editable. See the [editor guide](docs/editor.md)
and [reproducible benchmarks](benchmarks/README.md).

```sh
cargo run -p sund-cli -- convert lab.sund lab.sbf
cargo run -p sund-cli -- grade lab.sbf
cargo run -p sund-cli -- convert lab.sbf restored.sund
```

## Run the editor

Use Rust 1.100 or newer. Building the browser distribution also requires
Python 3 and a POSIX shell.

```sh
rustup target add wasm32-unknown-unknown
web/build.sh
python3 -m http.server 8172 --bind 127.0.0.1 --directory target/site
```

Open [localhost on port 8172](http://127.0.0.1:8172), or open
`target/Sund.html` directly for the single-file edition. Deploy the contents
of `target/site/` together on any static host. Both editions run the Rust
engine and file conversion locally.

Run `cargo run -p sund-gui` for the native GPUI editor. It requires a
graphical session and GPUI's platform dependencies. The Linux CI job in
[check.yml](.github/workflows/check.yml) lists build packages.

In the example lab, select PC0 and enter `ping 192.168.1.2`. Open Events
and choose ICMP to inspect an echo. For a live simulation, use Shift+Enter
on a numeric ping and press Step or Play. See the [editor guide](docs/editor.md)
for cabling, persistence, tests, and platform differences.

## Headless example

```text
$ sund demo two-subnets
=== Sund demo: Two subnets through a router ===
Devices: 5
Ping PC0 -> 192.168.2.10: 4/4 succeeded (100%)
Simulation: 116 events in 631us (quiescent: true)
```

Communication in Sund **emerges from implemented networking behavior**
(Ethernet learning, ARP, IP forwarding, ICMP) — there are no hardcoded
connectivity checks.

## Workspace layout

| Crate | Purpose |
|---|---|
| `sund-core` | Deterministic discrete-event scheduler, virtual time, IDs, RNG |
| `sund-packet` | Wire-accurate Ethernet/802.1Q, ARP, IPv4, IPv6, ICMP, ICMPv6, UDP, TCP headers |
| `sund-sim` | Simulation fabric: links, queues, dispatch, device trait, event log |
| `sund-protocols` | Device-agnostic protocol machinery (ping, DHCP, DNS sessions) |
| `sund-devices` | Device kernels (dual-stack host/router, L2 and multilayer switches) and device models |
| `sund-ios` | Independent Cisco IOS-compatible command interpreter |
| `sund-topology` | Hardware profiles, topology builder, JSON and SBF codecs |
| `sund-compat` | Packet Tracer container decoding and partial XML topology import (honest diagnostics) |
| `sund-activity` | Activity/assessment model evaluated against real simulation state |
| `sund-cli` | Headless runner, demos, console, benchmarks |
| `sund-app` | Shared editor, terminal sessions, simulation controls and presentation |
| `sund-gui` | Native GPUI editor |
| `sund-web` | WASM worker bridge for the static UI in `web/` |

The simulation engine has no UI dependencies and runs headlessly; identical
scenarios replay bit-identically.

## Quick start

```sh
cargo run -p sund-cli -- demo two-pcs        # two PCs through a switch
cargo run -p sund-cli -- demo two-subnets    # two subnets through a router
cargo run -p sund-cli -- bench scheduler     # use bench network for the fabric
cargo run -p sund-cli -- inspect lab.pkt      # decrypt and inspect a PT save
cargo run -p sund-cli -- import lab.pkt lab.sund  # partial, with diagnostics
cargo run -p sund-cli -- console lab.sund Router0 # imported device CLI
cargo run -p sund-cli -- ping lab.sund --from Router0 --to 10.0.0.2
cargo run -p sund-cli -- dhcp lab.sund --from PC0
cargo run -p sund-cli -- nslookup lab.sund --from PC0 --name pc0.example --server 192.168.1.1
cargo test --workspace                       # full test suite
```

## License

Apache-2.0. See [LICENSE](LICENSE). Reverse-engineering notes document
observed behavior of Packet Tracer for interoperability; no proprietary
code, binaries, or assets are included in this repository.
