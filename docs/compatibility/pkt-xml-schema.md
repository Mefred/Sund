# Packet Tracer XML Schema (decrypted save) — Observations

Date: 2026-12-13. Target: Packet Tracer 9.0.1 sample saves.
Provenance: element/tag structure read from saves decrypted with the
verified transform in `docs/compatibility/pkt-format.md`. Only tag paths
and attribute names are recorded here; no user data or proprietary values
are copied into the repository.

## Root document

```
<PACKETTRACER5>
  <VERSION>9.0.0.0000</VERSION>      # save schema version (varies: 6.x, 9.x)
  <PIXMAPBANK> / <MOVIEBANK>          # embedded images (9.x); absent in 6.x
  <NETWORK>
    <DEVICES>
      <DEVICE>…</DEVICE> …
    </DEVICES>
    <LINKS>
      <LINK>…</LINK> …
    </LINKS>
    <SHAPETESTS> <DESCRIPTION>
  </NETWORK>
  <SCENARIOSET> <OPTIONS> <PHYSICALWORKSPACE> <FILTERS> <CLUSTERS>
  <LINES> <RECTANGLES> <ELLIPSES> <POLYGONS> <USER_PROFILE> <MULTIUSER>
  <GEOVIEW_GRAPHICSITEMS> <SCRIPT_MODULE> <CODE_TESTING> …
  <CEPS> <EXT_PORT_MGR>              # external/CEPS integration (9.x)
</PACKETTRACER5>
```

The loader accepts this XML directly (before trying the encrypted path),
so both plain and container saves share the same schema.

## DEVICE

```
<DEVICE>
  <ENGINE>
    <TYPE model="1841" customModel="">Router</TYPE>   # model id + human class
    <NAME translate="true">Router0</NAME>
    <POWER>true</POWER>
    <MODULE> … </MODULE>                              # nested slots/ports
    <SYS_NAME> <SYS_CONTACT> <SYS_LOCATION>
    <RUNNINGCONFIG><LINE>…</LINE>…</RUNNINGCONFIG>    # IOS config lines
    <STARTUPCONFIG><LINE>…</LINE>…</STARTUPCONFIG>
    <CURRENT_COMMAND_SET> <FILE_MANAGER> <BOOT_SYSTEMS>
    <CONFIG_REGISTER> <NEXT_CONFIG_REGISTER> <CURRENT_BOOT_FILE>
    <VLANS> <VTP> <SECURITY> <ALGORITHM_SETTINGS> …
  </ENGINE>
  <WORKSPACE>
    <LOGICAL><X>…</X><Y>…</Y> … </LOGICAL>            # canvas position
    <PHYSICAL>…</PHYSICAL>                            # physical workspace
    <PHYSICAL_CPUR> … </PHYSICAL_CPUR>
  </WORKSPACE>
</DEVICE>
```

`DATA`/`LINKS` reference devices by their **0-based index** in the
`<DEVICES>` list (`FROM`/`TO` below), not by name.

### MODULE / PORT

`MODULE` nests `SLOT` → `MODULE` → `SLOT` (interface cards). Leaf `PORT`
elements carry the real interface state:

```
<PORT>
  <TYPE>eCopperFastEthernet</TYPE>   # eCopperFastEthernet, eSerial, eCopperGigabitEthernet, …
  <MACADDRESS>…</MACADDRESS> <BIA>…</BIA>
  <BANDWIDTH>100000</BANDWIDTH> <FULLDUPLEX>true</FULLDUPLEX>
  <IP>10.0.0.1</IP> <SUBNET>255.0.0.0</SUBNET> <PORT_GATEWAY/>
  <CLOCKRATE> <CLOCKRATEFLAG> <CHANNEL>
  <PORT_DHCP_ENABLE> <TIMEOUT> <DESCRIPTION>
</PORT>
```

`MODULE/TYPE` is `eNonRemovableModule` or `eInterfaceCard`; `MODEL` names
the card. This is the authoritative source for port/L2/L3 state and is
more reliable than re-deriving it from `RUNNINGCONFIG`.

## LINK

```
<LINK>
  <TYPE>eCopper</TYPE>               # eCopper, eSerial, …
  <CABLE>
    <FROM>0</FROM><PORT>FastEthernet0/0</PORT>   # device index + port name
    <TO>2</TO><PORT>FastEthernet0/0</PORT>
    <FROM_DEVICE_MEM_ADDR>…</FROM_DEVICE_MEM_ADDR>   # process-local, not stable
    <TO_DEVICE_MEM_ADDR>…</TO_DEVICE_MEM_ADDR>
    <FROM_PORT_MEM_ADDR>…</FROM_PORT_MEM_ADDR>
    <TO_PORT_MEM_ADDR>…</TO_PORT_MEM_ADDR>
    <TYPE>eCrossOver</TYPE>          # cable kind (straight/crossover/serial)
    <DCEDEV> <DCEPORT>               # serial DCE endpoint (for clocking)
  </CABLE>
</LINK>
```

`*_MEM_ADDR` values are runtime pointers from the originating process and
must be ignored on import; resolve endpoints by `FROM`/`TO` index plus
`PORT` name.

## Mapping plan to Sund (not yet implemented)

1. **Devices**: group `DEVICE/ENGINE/TYPE/@model` into Sund device kinds.
   `1841`/`2901`/`2811`/`IR1101` → router; `2960-24TT` → switch; `PC-PT`
   → PC; `PT8200`/`Power Distribution Device`/`NetworkController` are out
   of scope for the first importer (skip with an explicit diagnostic).
2. **Interfaces**: read leaf `PORT` nodes under `MODULE`, creating Sund
   interfaces from `NAME`+`TYPE`, and seed MAC/IP/subnet from the port.
3. **Links**: resolve `FROM`/`TO` + `PORT` to interface pairs; map cable
   `TYPE` to copper/serial link models.
4. **Config**: replay `<RUNNINGCONFIG>/<LINE>` through the Sund IOS
   command interpreter (same commands a user would type), rather than
   setting state directly, so imported state stays consistent by
   construction.
5. **Layout**: use `WORKSPACE/LOGICAL/X`,`Y` for canvas coordinates.

Anything not mapped must surface a per-item diagnostic; the importer must
never silently fabricate connectivity or state.

## Version differences [observed]

* 6.x saves (`<VERSION>6.0.0.0002</VERSION>`) have no `PIXMAPBANK`/
  `MOVIEBANK` and fewer top-level blocks; device/link/port structure is
  otherwise the same as 9.x in the samples inspected.
* 9.x adds `PIXMAPBANK`, `MOVIEBANK`, `CEPS`, `EXT_PORT_MGR`,
  `COMMAND_LOGS`, `CODE_TESTING`.

## Ethical scope

Only user-authored network structure is read. Activity/assessment
authorization (`SCENARIOSET`, `.pka` grading) is out of scope and is not
evaluated or bypassed.
