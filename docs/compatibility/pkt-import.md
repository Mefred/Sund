# Packet Tracer topology import (current status)

This document records what `sund import` can map from a decrypted Packet
Tracer save into a native `.sund` topology.

**Status:** partial, diagnostics-driven. The importer never silently drops
unsupported items; every skip is reported as a diagnostic with context.

## Inputs

- `.pkt` files that use the confirmed Twofish-EAX + XOR + `qCompress` +
  XML container (see `pkt-format.md`). Real 6.x/9.x samples decode.
- Plain XML saves that already contain a `<PACKETTRACER5>` document.

Not supported: `.pkz` ZIP containers (reported), and `.pkt` variants whose
EAX tag does not validate under the confirmed parameters (reported as a
decode error; no guessing).

## Usage

```sh
sund inspect lab.pkt                 # decoded XML metadata, counts, notes
sund import lab.pkt lab.sund         # writes topology after a build check
sund ping lab.sund --from R0 --to 10.0.0.2
sund dhcp lab.sund --from PC0
sund nslookup lab.sund --from PC0 --name host.example --server A.B.C.D
```

The importer refuses to write output if decoded XML cannot be parsed or if
the resulting topology fails the normal `TopologySpec::build()` validation.
Warnings and info notes are printed but do not block writing; errors do.

## Mapped

| PT concept | Sund mapping | Notes |
|---|---|---|
| `PC-PT` / `Server-PT` / `Laptop-PT` hosts | `pc` node | Imported as a plain host. Static IP/mask/gateway from the port become `ipconfig /ip ... /gw ...`. PT server-service definitions and DHCP client config are not imported. |
| 2960/2950-style switches | `switch` (`Switch2960`) | Port count inferred from model name (`2960-24TT` → 24+2). Unsupported port naming causes the device to be skipped. |
| ISR routers (1841/1941/2811/2901/2911…) | `router` (`RouterPorts`) | FastEthernet/GigabitEthernet/Serial layout inferred from model + referenced ports; only two-level `Fa/Gi x/y` and `Serial0/0/x` are modelled. |
| Copper/serial links | `LinkSpec` | Endpoints resolved by numeric index (6.x) or `save-ref-id` (9.x). Links to unsupported devices/ports are skipped with diagnostics. |
| IOS running/startup config | `NodeSpec.config` lines | Filtered through an allowlist of commands Sund's IOS session actually supports. Unsupported blocks (`router ospf/eigrp/rip`, `line *`, crypto, ACL/policy objects, etc.) are skipped and counted. |
| Interface admin state | `shutdown` / `no shutdown` | PT omits admin state when up; the importer emits `no shutdown` so the Sund default-down interface matches observed IOS default-up behavior. |

## Not mapped (reported)

- Multilayer switches, access points, wireless, controllers, IoT, power,
  coaxial/media devices.
- Three-level interface names (`GigabitEthernet0/0/0`, etc.).
- DHCP/SLAAC client configuration and PT server-service definitions
  (Sund currently offers DHCP/DNS service capability through router stacks,
  but this importer does not synthesize it from PT service tables).
- Routing protocols, ACLs/NAT, crypto, VTY/console line details, banners,
  per-VLAN spanning-tree tuning, and other IOS features not in Sund's CLI model.
- PT activity/assessment data (`.pka` scoring), physical workspace layout,
  GUI notes, and media blobs.

## Validation

- Synthetic XML fixtures cover schema parsing, supported mapping, config
  filtering, unsupported-device/link reporting, duplicate-name handling,
  shutdown-default behavior, and a full encode→decode→import→build round
  trip (no proprietary data).
- Real samples (outside the repo) were decoded and imported end to end;
  the imported `OSPF/ospf_auto_cost.pkt` topology built and passed
  router-to-router pings after config replay (OSPF config lines were
  reported as skipped; the connected/static-addressed links were enough
  for the ping).

## Provenance

Observed from real save files under `~/.sund-re/squashfs-root/opt/pt/saves`
and the decrypted XML structure documented in `pkt-xml-schema.md`. No PT
binary code, assets, or save files are included in this repository.

## Campus configuration subset

Supported two-part router Ethernet names may carry a positive decimal
subinterface suffix. The importer retains encapsulation dot1Q commands on
these units, including native VLANs, while cables still require physical
ports. Import limits inferred port counts to 256 per media family.
The interface filter also recognizes dynamic port security, maximum and
restrict or shutdown violation actions. Unsupported blocks produce diagnostics.
PKA grading rules and student restrictions are outside this mapping.

Switch configurations retain validated common-tree priority and interface
cost commands. Per-VLAN priorities and rapid mode commands are reported as
unsupported. Importing a redundant topology uses Sund's common tree.
