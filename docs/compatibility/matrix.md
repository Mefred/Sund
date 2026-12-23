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
| MAC learning, aging, flooding | ✅ | per-VLAN learning, aging, flooding and static entries |
| VLANs (access + trunk, native) | ✅ | tagged/untagged classification |
| Common spanning tree | 🔶 | Point-to-point switch links, BPDU exchange, priority and cost, alternate blocking and timed recovery. [Exercise](../../labs/README.md) |
| RSTP, PVST+, Rapid PVST+ | 🔶 | Point-to-point proposals and agreements, separate VLAN roots, tagging and pruning. Mixed common-tree boundaries tested on native VLAN 1 with a Linux bridge |
| STP protection | 🔶 | Interface PortFast, BPDU Guard with manual and timed recovery, BPDU Filter, Root Guard and Loop Guard. Point-to-point simulation. See [checklist](layer2-checklist.md) |
| MSTP | 🔶 | Region name, revision, VLAN mapping, internal elections and common boundaries. Tests cover three single-switch regions and two redundant three-switch regions with internal and boundary failures. Legacy boundary elections verified against Linux. Native MST peer unverified |
| DTP and VTP | 🔶 | Dynamic auto/desirable, nonegotiate and domain revision updates for Ethernet VLANs 1–1005. Optional Sund HMAC profile. TShark decodes VTPv2 summary and subsets. Cisco password compatibility remains unsupported |
| Voice and provider VLANs | 🔶 | Tagged voice on access ports and explicit QinQ provider trunks. No automatic phone provisioning |
| EtherChannel | 🔶 | Layer 2 and dual-stack routed Port-channel CLI, LACP active/passive, simulated PAgP desirable/auto, static on, source/destination MAC and IP hashing, aggregate STP cost and member failover. No hardware PAgP interoperability claim |
| ARP | 🔶 | RFC 826 learning and retries, PC conflict probes and gratuitous announcements. No continuous defense policy |
| IPv4 forwarding, longest-prefix | 🔶 | Configurable egress MTU, fragmentation, bounded reassembly and quoted PMTU feedback. Fragmentation of packets with options remains unsupported |
| Floating static routes | 🔶 | Recursive IPv4 next hops, static ECMP by address pair, administrative failover and physical interface tracking. No IP SLA tracking |
| Router-on-a-stick | 🔶 | IPv4 and IPv6 over tagged and native Ethernet subinterfaces. No QinQ |
| Physical Ethernet | 🔶 | Speed and duplex selection, half-duplex carrier sensing and seeded binary exponential backoff, serial compatibility checks and explicit switch MTUs. Per-station late drops and a shared eight-port hub. No cascaded repeaters or electrical model |
| DHCP snooping and ingress protection | 🔶 | Circuit-ID Option 82, fixed-window rate limits, binding-backed DAI and source validation, RA Guard. No static source bindings or remote-ID policy. RA Guard conservatively drops IPv6 fragments |
| Storm control | 🔶 | Broadcast, multicast and unknown unicast PPS thresholds with filter or shutdown. No percentage thresholds |
| CDP and LLDP | 🔶 | Opt-in CDPv2 and LLDP Ethernet subsets on routers and switches. Identity, port, capabilities, hold time, expiry. No independent hardware validation |
| SPAN | 🔶 | One local physical source and isolated destination. No remote SPAN |
| IGMP and MLD snooping | 🔶 | IGMPv1–3 and MLDv1–2 snooping, per-reporter filters, router ports and periodic and group-specific queries, independent source expiry. No source-specific query generation |
| Port security | 🔶 | Dynamic, static and sticky access-port sources. Protect, restrict, shutdown and administrative recovery. Absolute and inactivity timers apply to dynamic entries |
| ICMP echo/unreachable/TTL-exceeded | 🔶 | IPv4 extended ping, dual-stack echo traceroute, ICMPv6 packet-too-big, unreachable, parameter and hop-limit errors. Limited IPv6 quoting and header support |
| IPv6 / ND | 🔶 | Multiple SLAAC prefixes with independent DAD, deprecation and expiry. Scoped static routes, SVIs, NUD, router failover and validated on-link and better-router redirects. No OSPFv3 |
| IPv6 fragmentation | 🔶 | Source fragmentation of UDP and echo, destination reassembly, overlap rejection, atomic fragments, expiry, Hop-by-Hop and Destination Options. TCP and UDP jumbograms on high-MTU paths with configurable link queues. Tested with 1 MiB plus one byte of UDP payload. No IPsec |
| TCP | 🔶 | Dual-stack unicast sockets, handshake, half-close, RTT, PMTU, retransmission, Reno, negotiated SACK and window scaling. Timestamp echo, PAWS, DSACK reporting, limited transmit and bounded SACK pipe recovery. Scoped IPv6 sockets, inline urgent data, urgent notifications and jumbo urgent pointers |
| UDP | 🔶 | Dual-stack unicast, wildcard and connected sockets, echo, IPv6 ICMP errors and optional IPv6 source fragmentation. Scoped link-local endpoints and jumbo UDP. No application multicast |
| DHCP / DNS | 🔶 | DHCPv4 DORA + server pool, DNS `A`/NXDOMAIN on routers/hosts; one DHCP helper per ingress, VLAN snooping with trusted ports, positive DNS cache. No automatic renewal |
| RIPv2 | 🔶 | Multicast responses, poison reverse, timeout and triggered updates. No ECMP or authentication |
| OSPFv2 | 🔶 | Single-area point-to-point, multipoint and [broadcast election](../../labs/broadcast.sund), paged exchange, Router/Network-LSAs, SPF, cost, Hello/dead timers, ACLs and grading. Broadcast multicast flooding, unicast repair and [partition recovery](../../labs/partition.sund). No multi-area or authentication |
| EIGRP / BGP | 📋 | No dynamic adjacencies |
| IPv4 ACLs | 🔶 | Numbered standard and extended lists, inbound and transit outbound, counters |
| NAT/PAT | 🔶 | Router static IPv4 mappings, proxy ARP and one numbered ACL interface overload rule. ICMP echo, UDP and TCP header translation, idle expiry and [graded lab](../../labs/nat.sund). No pools, fragments, ICMP error translation or hairpinning |
| Wireless | 📋 | |

## Devices

| Device | Status | Notes |
|---|---|---|
| PC (end host) | ✅ | console with ipconfig/ping/arp |
| Switch (2960-style L2) | ✅ | 8 FE + 1 GE default, 24 FE + 2 GE available |
| Router (2911-style) | ✅ | GE + serial ports, static routing |
| L3 switch | 🔶 | 3560, 3650 and generic profiles with dual-stack SVIs, routed ports and bundles, static routes, RIPv2, ACLs and DHCP relay |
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
| PT assessment import | 📋 | PKA topology subset only |
| Sund activities | 🔶 | Weighted typed checks, prerequisites, hints and progress. No protected grading |
| SBF v1 | ✅ | [Binary specification](../specifications/sbf.md), deterministic native and WASM output |
| Export to PT formats | 📋 | legal/technical review first |
| Native `.sund` format | ✅ | versioned JSON, stable serialization and optional positions |

## Application layer

| Feature | Status |
|---|---|
| Ping (IOS + Windows presentations) | ✅ |
| DHCPv4 client/server | ✅ | bounded DORA, lazy lease expiry, relay, no renewal timers |
| DHCPv6 client/server | 🔶 | Direct Ethernet IA_NA, one router pool, DAD, Decline, Renew, Rebind, expiry and route learning via RA. No relay or prefix delegation |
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
| Local files | Platform dialogs, JSON and SBF | Upload, JSON and SBF downloads and local recovery |
| Sund activities | Instructions, progress and grade | Author and grade |
| Redundant campus | STP lab on an empty canvas, port labels, STP filter and +60s | Workspace exercise, endpoint markers, STP filter and +60s |
| Partial PT import | Shared importer | Shared importer in worker |
| Panels and minimap | Toggle, terminal height controls, overview | Draggable dividers, collapse and clickable overview |
| Validation | Rust tests, build and startup smoke check | [Chromium integration test](../../web/test.cjs) for static and standalone editions |

Both editions support Ethernet rates limited by the selected hardware.
Serial cabling, cable pinouts and PT activity grading remain unsupported.


## Hardware scope

The shared catalog provides wired PCs and laptops, three 2960 layouts, a
two-port bridge, 24- and 48-port gigabit L2 switches and 1841, 1941, 2811, 2911, 4321 and
4331 router profiles. Profiles select port layouts and share kernels.
Router naming uses two-part Ethernet indices even for newer models.
Multilayer profiles 16, 17 and 18 provide 24 FastEthernet plus two gigabit ports, 24 gigabit ports and eight gigabit ports respectively.
Wireless, removable modules and chassis-specific
operating systems are outside this implementation.
