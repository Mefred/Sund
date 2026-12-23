# Layer 2 implementation checklist

A check means the named behavior has a passing simulation test. An unchecked
item can include partial support. See the [compatibility matrix](matrix.md)
for scope. Run `cargo test -p sund-app --test tree` for the baseline.

## Spanning tree

- [x] Common tree priority and link cost election, listening, learning and forwarding
- [x] Rapid proposal and agreement on point-to-point links
- [x] Independent PVST+ and Rapid PVST+ elections, trunk tagging and pruning
- [x] Classic and rapid fallback on a mixed segment
- [x] PVST+ and common-tree boundary forwarding on native VLAN 1
- [x] Native VLAN mismatch detection and recovery
- [x] PortFast and operational edge loss on BPDU reception
- [x] Interface BPDU Guard and manual recovery
- [x] Timed BPDU Guard recovery
- [x] Interface BPDU Filter in both directions
- [x] Root Guard and recovery
- [x] Loop Guard and recovery
- [x] TCN acknowledgement and TC propagation
- [x] TCN retry under controlled acknowledgement loss
- [x] Per-instance dynamic MAC invalidation
- [x] MST region name, revision and VLAN map
- [x] MST internal instance elections and mapping
- [x] MST revision boundary and return to internal forwarding
- [x] Three single-switch MST regions, external cost changes and recovery
- [x] Multiple regions with redundant internal paths
- [x] Bidirectional 802.1D root election with a Linux bridge in all five Sund modes
- [ ] Native rapid, MST region and tagged per-VLAN peering with independent implementations

## VLANs and aggregation

- [x] Access VLANs and trunk allow lists
- [x] Static, LACP and simulated PAgP Layer 2 bundles, failure and minimum links
- [x] DTP negotiation and nonegotiate
- [x] VTP Ethernet VLAN domain, revision, subset synchronization and deletion
- [x] VTP transparent relay failure and recovery
- [x] VTP multipart ordering, expiry and replay rejection
- [x] Sund peer authentication across ordered multipart VTP updates
- [x] Independent TShark decoding of MST records and VTP summary and subset fields
- [ ] Cisco VTP password format and live external peering
- [x] Voice VLAN classification
- [x] QinQ encapsulation and stacked tag codec
- [x] Verify customer tag after provider egress
- [x] Voice and service VLAN grading after JSON and SBF reopen and shutdown
- [x] Dual-stack routed physical switch ports
- [x] Routed static EtherChannel
- [x] Routed LACP and PAgP
- [x] Configurable MAC and IP load balancing

## Security

- [x] Static and sticky secure MAC persistence
- [x] Protect, restrict and shutdown violations
- [x] Absolute and inactivity aging of dynamic secure addresses
- [x] DHCP snooping Option 82 and rate limits
- [x] Binding expiry and cable removal
- [x] Renewal ACK, mismatched and valid release, port shutdown and access VLAN reassignment
- [x] Binding revalidation after aggregate membership and VTP changes
- [x] Dynamic ARP Inspection
- [x] IP Source Guard
- [x] IPv6 RA Guard
- [x] Storm control PPS thresholds, filter, shutdown and recovery

## Ethernet and discovery

- [x] Static MAC configuration
- [x] MAC moves and stale forwarding prevention
- [x] Speed and duplex negotiation, forced mismatch, shared half-duplex serialization
- [x] Two-endpoint half-duplex collision detection and backoff
- [x] Per-transmitter late collision detection and drops at the 512-bit slot boundary
- [x] Unmanaged eight-port repeater, shared contention, deterministic retries and unicast repetition
- [x] Serial versus Ethernet compatibility and explicit switchport jumbo MTUs
- [x] CDP advertisements, neighbor table and expiration
- [x] LLDP advertisements, neighbor table and expiration
- [x] SPAN ingress and egress mirroring
- [x] Passive IGMPv1 and v2 snooping
- [x] Passive MLDv1 snooping
- [x] IGMPv3 and MLDv2 per-reporter source filters
- [x] Periodic general queries with lower-address suppression
- [x] Group-specific last-listener queries, report cancellation and independent source timers

## Reproduce the switching labs

Run the focused integration suites with the following command.

```sh
cargo test --locked -p sund-app --test tree --test vlan_control --test routed \
  --test security --test relay --test physical --test discovery
```

The [routed campus](../../labs/routed-bundle.sund) and
[guarded classroom](../../labs/guarded.sund) exercises also run in
`web/test.cjs`. The browser test configures the devices through their
terminals and verifies grading. The security test injects multicast
membership reports directly into the virtual network. There is no end-user
host multicast subscription command yet.
