# Compatibility Matrix

Status legend: ✅ implemented & validated · 🔶 partial · 📋 planned · ❌ not
supported (explicitly reported, never silently ignored).

Behavioral compatibility is validated against public standards; PT-behavior
differences are validated by controlled observation where possible (see
`docs/re/methodology.md`).

## Simulation behavior

| Feature | Status | Notes |
|---|---|---|
| Deterministic event scheduling | ✅ | `(time, seq)` FIFO; identical replay verified by tests |
| Virtual time, pause/resume/step | ✅ | step = one event or one interval |
| Snapshots & restore | ✅ | in-memory; mid-flight frames restored exactly |
| Serialization delay, IFG, propagation | ✅ | store-and-forward model |
| Egress queues, tail drop, media loss | ✅ | deterministic RNG for loss |
| Faster-than-real-time | ✅ | ~18,800× on demo workload (debug build) |
| Multi-threaded execution | 📋 | after profiling; determinism preserved |

## Networking

| Feature | Status | Notes |
|---|---|---|
| Ethernet II + 802.1Q wire formats | ✅ | encode/decode with checksums where applicable |
| MAC learning, aging, flooding | ✅ | per-VLAN |
| VLANs (access + trunk, native) | ✅ | tagged/untagged classification |
| STP / RSTP | 📋 | graphical editors reject switch cycles before simulation |
| EtherChannel | 📋 | |
| ARP | ✅ | RFC 826 processing order, hold queue, retransmit |
| IPv4 forwarding, longest-prefix | ✅ | connected + static |
| ICMP echo/unreachable/TTL-exceeded | ✅ | correct quoting |
| IPv6 / ND | 📋 | header format support planned in sund-packet first |
| TCP/UDP stacks | 🔶 | TCP unimplemented; UDP decode/checksum and service dispatch done |
| DHCP / DNS | 🔶 | DHCPv4 DORA + server pool, DNS `A`/NXDOMAIN on routers/hosts; no relay, renewal timers, or separate server device |
| OSPF / EIGRP / RIP / BGP | 📋 | after static-routing maturity |
| NAT/PAT, ACLs | 📋 | |
| Wireless | 📋 | |

## Devices

| Device | Status | Notes |
|---|---|---|
| PC (end host) | ✅ | console with ipconfig/ping/arp |
| Switch (2960-style L2) | ✅ | 8 FE + 1 GE default, 24 FE + 2 GE available |
| Router (2911-style) | ✅ | GE + serial ports, static routing |
| L3 switch | 📋 | |
| Server (HTTP/DHCP/DNS) | 📋 | DHCP/DNS server capability is currently on router IPv4 stacks |
| Access point / wireless | 📋 | |
| IoT devices | 📋 | |

## CLI

| Feature | Status | Notes |
|---|---|---|
| User/Priv EXEC, config modes | ✅ | |
| Abbreviations, `?` help, tab completion | ✅ | |
| History | ✅ | per-device terminal history and arrow keys |
| Running/startup config, reload | ✅ | same interpreter for load & reload |
| Interface/VLAN/routing/line commands | ✅ | subset documented in ios-cli spec |
| DHCP pool and static DNS host commands | ✅ | router `ip dhcp pool`, `ip host`; `show ip dhcp binding`, `show ip host table` |
| PC DHCP and DNS client commands | ✅ | `ipconfig /dhcp`, `nslookup` |
| Realistic IOS error text | 🔶 | caret marker + incomplete/ambiguous; fuller corpus pending RE comparison |

## Packet Tracer file formats

| Feature | Status | Notes |
|---|---|---|
| `.pkt`/`.pka`/`.ptd` container inspection | ✅ | honest reporting; see pkt-format.md |
| Container decryption/decoding | ✅ | confirmed Twofish-EAX/XOR/qCompress for tested `.pkt` saves; variant failures reported |
| Topology import (devices/links) | 🔶 | supported PC/switch/router subset; unsupported items reported (see pkt-import.md) |
| Device configuration import | 🔶 | allowlist-filtered IOS/`ipconfig` replay; unsupported blocks reported |
| Activity import & evaluation | 📋 | independent fixtures only |
| Export to PT formats | 📋 | legal/technical review first |
| Native `.sund` format | ✅ | versioned JSON, stable serialization and optional positions |

## Application layer

| Feature | Status |
|---|---|
| Ping (IOS + Windows presentations) | ✅ |
| DHCPv4 client/server | ✅ | bounded DORA, lazy lease expiry, no relay/renewal timers |
| DNS client/server (`A`, NXDOMAIN) | ✅ | UDP/53, static authoritative zone; no recursion |
| HTTP/FTP/SSH/Telnet | 📋 |

## Graphical editors

| Capability | Native GPUI | Browser |
|---|---|---|
| Device search, placement, drag, zoom, pan and snapping | Yes | Yes |
| Group editing, duplicate, delete, undo and redo | Shift selection | Shift selection and marquee |
| Explicit Ethernet interfaces and automatic ports | Inspector and Cable tool | Cable picker and Auto-select |
| Terminal history, completion and help | Yes | Yes |
| PC tools | Command shortcuts and DHCP | IP form, DHCP, ping, DNS and reachability assessment |
| Trace filters and frame details | Click event, cycle filter | Click event, filter dropdown |
| Local files | Platform dialogs | Upload, download and local recovery |
| Partial PT import | Shared importer | Shared importer in worker |
| Panels and minimap | Toggle, terminal height controls, overview | Draggable dividers, collapse and clickable overview |
| Validation | Rust tests, build and startup smoke check | [Chromium integration test](../../web/test.cjs) for static and standalone editions |

Both editions support Ethernet rates limited by the selected hardware.
Serial cabling, cable pinouts, STP and PT activity grading remain unsupported.
