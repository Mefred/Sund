# Sund

Sund is an open-source network simulation platform written in Rust with
native GPUI and local WebAssembly frontends. It independently reimplements the functionality of Cisco
Packet Tracer, with the long-term goal of extensive functional and
file-format compatibility — while being substantially more modern,
performant, extensible, and maintainable.

## Status

Build a lab in the browser or on the desktop, configure the devices through
their consoles, then inspect traffic as it crosses the links. Sund implements
Ethernet switching, ARP, IPv4 routing, ICMP, UDP service dispatch, DHCPv4
and DNS. See the [compatibility matrix](docs/compatibility/matrix.md) for limits.

![Sund in Chromium showing a four-device routed lab and successful ping](docs/studio.png)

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
| `sund-packet` | Wire-accurate Ethernet/802.1Q, ARP, IPv4, ICMP, UDP, TCP headers |
| `sund-sim` | Simulation fabric: links, queues, dispatch, device trait, event log |
| `sund-protocols` | Device-agnostic protocol machinery (ping, DHCP, DNS sessions) |
| `sund-devices` | Device kernels (IPv4 host/router, L2 switch) and device models |
| `sund-ios` | Independent Cisco IOS-compatible command interpreter |
| `sund-topology` | Declarative topologies and the versioned `.sund` file format |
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
cargo run -p sund-cli -- bench               # scheduler + fabric benchmarks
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
