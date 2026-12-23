# Sund Binary Format v1

SBF stores an ordered topology, initial configuration and optional local activity.
Device order determines simulation IDs and MAC addresses. Reordering for better
compression could change behavior, so the encoder groups adjacent equal models.
The [codec](../../crates/sund-topology/src/sbf/mod.rs) is shared by Rust and WASM.

## Primitives and framing

All counts and indices use shortest-form unsigned LEB128 unless specified.
Indices start at zero. Signed values use zigzag followed by unsigned encoding.
Strings are byte count followed by UTF-8. IP addresses are four bytes in
network order. Packed fields start at the low bit of each byte, least significant
bit first, and zero-pad each stream to the next byte. Width zero encodes zeros.

The first three bytes are ASCII SND. Byte four has version 1 in the high nibble,
bit 0 for one zlib stream covering the remaining payload, and bit 1 for an
activity. Bit 2 selects the optional static Huffman run column. Bit 3 is
reserved and must be zero. The encoder compares
complete compressed and raw sizes, keeping raw on ties. Within the raw payload
it compares candidate columns including metadata. With at least two
device runs, it evaluates both tag layouts with and without zlib. Equal
lengths favor the original layout. Earlier v1 files remain readable. Older
readers can reject the extension flag or unfamiliar predicates. Local choices need not give
the global minimum after compression. Stable output assumes the same codec
and compressor version. Readers reject unknown versions and trailing data.

## Payload in order

1. **Title and count.** Write the title string and total device count.
2. **Device runs.** Repeat until the total is reached. A tag byte has kind
   0 PC, 1 switch, 2 router or 3 hub in bits 0–1, model in bits 2–3 and custom names
   in bit 4. Remaining bits are zero. Write positive run length then model.
   Model 0 uses defaults. Model 1 uses two little-endian u16 counts for switch
   Fast Ethernet and Gigabit, or router Gigabit and serial. Model 2 uses three
   such router counts for Fast Ethernet, Gigabit and serial. Model 3 uses one
   [stable profile ID](../../crates/sund-topology/src/catalog.rs). Names default
   to PC, SW, R or H plus the per-kind ordinal starting at 0, including renamed
   devices in the count. If bit 4 is set, write override count then pairs of
   run-local index and name string.
   With flag bit 2, write the run count and then a single packed column of
   run descriptors before any model data. In transmission order the static
   prefix codes are 0 for PC, 10 for switch and 11 for router. Each code
   is followed by the two model bits, custom-name bit and a singleton bit.
   Pad once after the last descriptor. Write the same run bodies in order
   without tag bytes and omit the count when the singleton bit is set.
3. **Positions.** Mode byte 0 means absent, 1 all, 2 a packed one-bit presence
   mask in device order. For present devices write X then Y as axes.
4. **Configuration.** Same mode byte and mask convention. Each included device
   has a line count followed by opcodes. Alternatively mode 3 uses a mask and
   one address axis for devices with a single ipconfig /ip assignment on a /24
   without a gateway. Interpret IPv4 as a big-endian u32 cast to signed i32.
5. **Links.** Write link count. If positive, write a port-name dictionary count
   and entries in first-use order. Then write device pairs and port dictionary
   pairs. Each pair stream has mode byte 0 for alternating A,B indices packed
   at ceil(log2(cardinality)) bits, or 1 for A axis followed by B axis.
   Finally write sparse override keys in link order, each equal to four times
   the link index plus flags. Bit 0 adds bandwidth in bps, bit 1 adds latency
   in microseconds, in that order. An optional queue override follows any
   bandwidth and latency override for the same link. Its key is
   `4 * (link_index + 1)`, followed by the unsigned byte capacity per
   direction. This uses previously invalid nonzero keys with both flag bits
   clear. Earlier readers reject files with this extension. Omitting the
   override preserves the earlier encoding. Duplicate and out-of-order
   records are invalid. Key zero terminates.
6. **Optional activity.** Write instruction and feedback strings, attempts,
   best score and objective count. Each objective has title and hint strings,
   points, prerequisite index plus one (zero for none), predicate byte,
   device name string and operands below. Dependencies point backwards.

| Predicate | Operands |
|---|---|
| 0 connectivity | IPv4 target and one-byte minimum success percentage |
| 1 interface subnet | Port, IPv4 network and IPv4 mask |
| 2 access VLAN | Port and VLAN ID |
| 3 trunk membership | Port and VLAN ID |
| 4 dynamic port security | Port and maximum |
| 5 route lookup | IPv4 destination and gateway |
| 6 STP alternate blocking | Port |
| 7 STP root bridge | No additional operands |
| 8 explicit ACL denial | List number as unsigned varint, source device string, IPv4 destination |
| 9 DHCP lease | IPv4 server, IPv4 gateway |
| 10 DNS A answer | Domain string, IPv4 answer |
| 11 IPv6 echo | 16 network-order address octets, requiring four successful probes |
| 17 STP protection | Port and state string |
| 18 MST regional root | VLAN and instance as unsigned varints |
| 19 VTP learned VLAN | Domain string and VLAN varint (up to 1005) |
| 20 voice VLAN | Port and VLAN varint |
| 21 tunnel service VLAN | Port and VLAN varint |
| 22 guarded access | Port and VLAN varint. Requires a live secure DHCP binding, ARP inspection, IPv4 source verification and RA Guard |
| 23 discovery neighbor | Local switch port, protocol byte (0 CDP, 1 LLDP), advertised system name string |
| 12 installed OSPF route | IPv4 destination and IPv4 gateway, four network-order bytes each. The winning route must be learned by OSPF |
| 13 EtherChannel | Group varint (1–4096), mode byte (0 active, 1 passive, 2 on, 3 auto, 4 desirable), positive minimum bundled member count as varint |
| 14 DHCPv6 lease | Server device name string. Match the PC address, client MAC and server identity against a live binding |
| 15 PAT echo | Router name in the common device field, source PC string, destination IPv4 and expected global IPv4 in network byte order (four bytes each) |
| 16 OSPF election | Observer in the common device field, interface string, DR and BDR interface IPv4 addresses in network order. Requires Full adjacency to remote leaders and local membership in the elected network |

OSPF network mode and priority use IOS strings. Adjacencies, election results and LSAs are rebuilt on load.

NAT configuration uses IOS strings. Transient bindings and expiry timers are omitted.

Multilayer profiles use existing switch profile records with IDs 16–18.
IPv6 commands use the configuration string path. A PC requesting SLAAC or DHCPv6
stores its request and reacquires its address when simulation resumes.
Readers lacking these IDs or predicates must reject the unknown values.

## Column and dictionary codes

An axis starts with signed origin, then one mode byte for the remaining
successive signed deltas. Choose the first shortest candidate in this order.

| Mode | Data |
|---|---|
| 0 | Individual zigzag varints |
| 1 | Single repeated signed stride |
| 2 | Width byte then packed zigzag deltas |
| 3 | Width byte, positive GCD scale, packed zigzag quotients |
| 4 | Signed default stride, positive gaps between one-based exception indices starting from zero and their replacement signed deltas, then zero gap |

Port tag byte 0 precedes a string, 1 means FastEthernet0 and 2 means Fa0.
Tags 3 through 8 precede a numeric suffix for FastEthernet0/, GigabitEthernet0/,
Fa0/, Gi0/, Serial0/0/ and Gig0/ respectively.

Line opcode byte 0 appends a literal string to the shared line dictionary,
1 references an earlier dictionary index. Codes 2 through 11 in order are
`exit`, `no shutdown`, `shutdown`, `switchport mode trunk`,
`switchport mode access`, `switchport port-security`,
`switchport port-security violation restrict`, `interface GigabitEthernet0/0`,
`interface GigabitEthernet0/1` and `interface FastEthernet0/1`. Codes 12 and 13
encode `ipconfig /ip ADDRESS 255.255.255.0` using four address bytes, with code
13 appending ` /gw GATEWAY` using four more.

## Limits, migration and verification

The decoder limits encoded and inflated files to 16 MiB, applies a separate
16 MiB budget to strings and references, and caps strings at 65,535 bytes.
Maximums are 65,535 devices, 1,024 physical ports per device, 262,144 physical
ports overall, 262,144 links, 262,144 configuration lines and 128 objectives.
Decoding checks structure. Building the simulation separately checks the lab.
SBF has no earlier binary version. The JSON reader upgrades version-zero
documents matching the existing schema to v1. Use CLI convert for migration.

Run `cargo test -p sund-topology --test sbf` for generated cases, corruption,
migration and an 18-byte four-PC golden fixture. Build the bounded stdin
mutation harness with `cargo build -p sund-topology --example fuzz_sbf`.
See [measurements](../../benchmarks/README.md) for size and timing comparisons.

The default codec preserves every coordinate. The CLI's explicit
`convert input.sund output.sbf --grid 20` rounds positions before encoding,
with ties away from zero and grid indices clamped at signed 32-bit bounds.
Spacing is 1–65535. Export loses the original positions and can overlap
devices. A coarser grid does not guarantee fewer bytes.

SBF v1 is readable by anyone holding the file. It provides no
authentication, confidentiality or tamper resistance. Local scores are editable.
A future private grader could accept a lab revision ID and submitted configuration,
rebuild a trusted initial lab with server-held rules, and return a signed result.
This would be an optional service separate from offline practice.

The unmanaged eight-port repeater uses the previously reserved kind 3,
with model 0 or catalog profile 30. Its name prefix is H. The optional
three-symbol Huffman column cannot represent a hub, so files containing
one use regular runs. Existing PC, switch and router codes are unchanged.
Readers predating kind 3 reject files containing a hub.
