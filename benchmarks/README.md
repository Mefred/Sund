# Reproducing Sund measurements

Run from the checkout root with Rust, Python 3, zstd and brotli installed.
The last command needs Playwright with Chromium and the static site served
on localhost port 8172 as described in the main README.

```sh
python3 benchmarks/sbf.py > /tmp/sizes.csv
cargo run --release -p sund-topology --example variants
cargo run --release -p sund-app --example trees
cargo run --release -p sund-topology --example memory -- target/sizes/10000.sbf
cargo run --release -p sund-cli -- bench scheduler
cargo run --release -p sund-cli -- bench network
node web/profile.cjs
```

## Encoded bytes

The [full CSV](sbf.csv) includes seven-run median encode and decode times in
whole microseconds. The first five columns after device count are raw section
bytes. Header includes title and node count. These labs have no activity.
SBF compares raw and zlib for both device encodings. JSON is the existing pretty-printed format.

| Devices | Header | Devices | XY | Config | Links | Raw | SBF | JSON | JSON zlib |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 12 | 2 | 9 | 9 | 7 | 39 | 39 | 616 | 224 |
| 5 | 12 | 8 | 11 | 9 | 20 | 60 | 60 | 1655 | 342 |
| 10 | 12 | 8 | 17 | 10 | 36 | 83 | 83 | 3326 | 434 |
| 25 | 12 | 8 | 27 | 12 | 66 | 125 | 109 | 8419 | 697 |
| 100 | 12 | 8 | 146 | 21 | 187 | 374 | 162 | 34053 | 2054 |
| 1000 | 13 | 9 | 1866 | 143 | 1700 | 3731 | 257 | 346185 | 19524 |
| 10000 | 13 | 10 | 18616 | 1373 | 17576 | 37588 | 409 | 3519700 | 175129 |
| 1000-jitter | 13 | 9 | 3059 | 143 | 1700 | 4924 | 2899 | 346272 | 22659 |
| 10000-jitter | 13 | 10 | 31192 | 1373 | 17576 | 50164 | 26375 | 3519838 | 207348 |

The generator connects two PCs directly, then uses chained access switches
with up to 24 PCs each, sequential /24 addresses and grid positions. Jitter
adds deterministic offsets from −59 to +59 on each axis. Repetition makes
the regular grid exceptionally small. Even the jittered files retain regular
links, names and addresses. These results do not predict arbitrary class projects.
No comparable redistributable Packet Tracer lab set was used.

For the 10,000-node grid the projected static Huffman byte count was 31,342,
verified byte rANS 29,150, Zstandard level 3 291 and Brotli quality 5 250.
The entropy probes use the 25-device raw payload as a shared training model,
including a four-byte length and excluding model distribution costs. Huffman
is a code-length estimate. rANS checks every decoded symbol. The external
compressors include a four-byte SBF header in comparisons. Zstandard and
Brotli saved 144 and 1,073 bytes respectively over production SBF on the
10,000-node jittered case. V1 keeps the existing portable zlib dependency.
No experimental codec is required for reading a lab.

## Local observations

Linux, Intel Core Ultra 5 125H, optimized Rust, one machine. Grid encode
and decode at 10,000 devices took 10.62 and 5.06 ms median. Building that
decoded document took 23.21 ms and increased process RSS by 17,784,832 bytes
(1,778 per device). The Linux RSS delta excludes decoding and includes allocator
effects. The scheduler pushed a million events in 20 ms and popped them in
101 ms. Two PCs and a switch processed 10,822 events at about 1.77 million
events/s with 800 of 800 echo replies.

Headless Chromium at 1440 × 900 measured 1.9 ms median worker ping round trip,
12.9 ms to open a 200-PC JSON document, 0.144 ms of JS per pan transform
and 16.67 ms between animation frames. Worker wall time includes messaging.
It is distinct from simulated packet latency. Repeat locally before comparing
changes. These samples are observations, with no pass threshold.

## Mixed layouts and bridge convergence

The [variant measurements](variants.csv) compare the previous best of raw
and zlib with the new adaptive output. The compact type column saved five
bytes on twelve alternating default PCs, switches and routers (24 to 19).
On 300 alternating devices, both encoders selected the original 34-byte
compressed layout. The mixed cases isolate device metadata without cables.
The separate grid20 column explicitly rounds coordinates. It shrank the
10,000-device jitter case to 14,977 bytes but increased the triangle by one.

The graded triangle occupies 2,685 bytes when emitted by Sund's JSON writer,
465 raw binary bytes and 345 compressed SBF bytes. Raw accounting is 22
header, 4 devices, 17 coordinates, 44 configuration, 19 links and 359 activity.

The trees example runs independent three-switch rings for 35 virtual seconds,
verifies one alternate per ring in aggregate and reports three-run medians.
Construction and validation are outside the timed interval. The comparison
uses identical events before and after replacing linear link lookup.

| Triangles | Events | Linear lookup | Direct slot with binary search fallback |
|---:|---:|---:|---:|
| 1 | 382 | 117 µs | 117 µs |
| 100 | 38,200 | 14.22 ms | 12.52 ms |
| 1,000 | 382,000 | 325.37 ms | 175.44 ms |

A repeat after the remaining changes measured 183.79 ms at 1,000 rings.
These independent rings measure dispatch load at fixed diameter. They do
not measure propagation across a single large spanning tree.

## Control-plane labs

Run `cargo run --release -p sund-app --example convergence`. The example
adds the solution commands to each lab and reopens the resulting SBF 21
times. It steps the scheduler until both bundle ends have selected both
members and entered forwarding, or both branch routers have a route to the
remote host. The timed interval includes checking these conditions after
each event. It excludes opening the file and the subsequent four-probe ping.
Every run asserts identical event counts and virtual time, then zero ping loss.

| Solved lab | Virtual time | Events | Median wall time | JSON bytes | Raw | SBF |
|---|---:|---:|---:|---:|---:|---:|
| LACP dual uplink | 8 s | 92 | 49.115 µs | 2592 | 469 | 327 |
| PAgP dual uplink | 8 s | 92 | 62.585 µs | 2604 | 478 | 324 |
| Three-hop branch | 1.000003008 s | 26 | 26.15 µs | 3094 | 692 | 363 |

| Raw bytes | Header | Devices | Positions | Configuration | Links | Activity |
|---|---:|---:|---:|---:|---:|---:|
| LACP dual uplink | 17 | 4 | 13 | 147 | 16 | 272 |
| PAgP dual uplink | 17 | 4 | 13 | 147 | 16 | 281 |
| Three-hop branch | 22 | 4 | 13 | 417 | 15 | 221 |

In this checkout the trees example measured 222.999 ms for 382,000 events
across 1,000 independent classic STP triangles. Wall times are single-machine
observations and vary with system load.

## Graded gateway labs

Run `cargo run --release -p sund-app --example gateways`. The example
configures each solution through the console and reopens SBF 21 times.
The median includes forking and grading the network from cold caches.
It excludes file opening and verifies a full score on every run.
The SLAAC and DHCPv6 cases also advance virtual time for address acquisition and duplicate detection.

| Lab | JSON | Raw | SBF | Grade median |
|---|---:|---:|---:|---:|
| Campus core | 2439 | 541 | 321 | 159.758 µs |
| IPv6 branch | 2791 | 693 | 355 | 164.347 µs |
| IPv6 branch with SLAAC | 2735 | 647 | 354 | 165.275 µs |
| Stateful DHCPv6 | 2994 | 751 | 414 | 235.172 µs |
| Static NAT and overload | 3096 | 683 | 426 | 246.697 µs |

| Raw bytes | Header | Devices | Positions | Configuration | Links | Activity |
|---|---:|---:|---:|---:|---:|---:|
| Campus core | 17 | 5 | 12 | 294 | 12 | 201 |
| IPv6 branch | 17 | 8 | 12 | 391 | 20 | 245 |
| IPv6 branch with SLAAC | 17 | 8 | 12 | 345 | 20 | 245 |
| Stateful DHCPv6 | 21 | 8 | 12 | 438 | 20 | 252 |
| Static NAT and overload | 27 | 9 | 16 | 318 | 20 | 293 |

### Three-router OSPF branch

Run `cargo run --release -p sund-app --example convergence`. In 21 local
runs the solved OSPF lab reached bidirectional routing after 118 events
and 5 virtual seconds every time. Median elapsed time was 213.012 µs
excluding loading and the subsequent four successful ICMP probes.
JSON used 3322 bytes and SBF used 389. Before compression the 736 bytes
comprised 17 header, 4 devices, 13 positions, 404 configuration, 15 links
and 283 activity bytes.

### OSPF shared transit

The same convergence example opens the solved six-node multipoint lab
21 times. Both LAN routes were available after 355 events and four virtual
seconds in every run. Median elapsed time to that point was 622.5 µs.
Each run then verified four ping replies. JSON occupied 4,075 bytes and
SBF occupied 407 bytes. The 791 uncompressed bytes comprised 25 header,
6 devices, 18 positions, 446 configuration, 24 links and 272 activity bytes.

### OSPF broadcast election

Run `cargo run --release --locked -p sund-app --example convergence`.
The seven-node broadcast case uses two-second Hellos and an eight-second
dead interval. All 21 SBF reopens reached bidirectional LAN routing at
15 virtual seconds and 971 events. Median elapsed simulation time was
1.82938 ms, excluding loading and the following four successful probes.
The solved project used 5,414 bytes in JSON and 551 bytes in SBF. Before
compression, 1,112 bytes comprised 29 header, 8 devices, 19 positions,
615 configuration, 28 links and 413 activity bytes.

The previous per-neighbor broadcast implementation processed 1,044 events
to reach the same virtual time. Multicast delivery reduced the count by
73 (7%). Median elapsed times were close enough that these runs do not
establish a wall-clock speedup.
