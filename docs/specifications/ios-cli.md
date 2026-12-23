# IOS-Compatible CLI — Functional Specification

Status: implemented subset, tested. Sund's CLI is an independent
interpreter that binds commands directly to simulated device state. It is
not a transcript replayer: `show` commands read live state, configuration
commands mutate it, and `ping` actually runs the simulation.

## 1. Modes

| Mode | Prompt | Entered by |
|---|---|---|
| User EXEC | `NAME>` | session start (switch/router) |
| Privileged EXEC | `NAME#` | `enable` |
| Global config | `NAME(config)#` | `configure terminal` |
| Interface config | `NAME(config-if)#` | `interface NAME` |
| DHCP pool config | `NAME(config-dhcp)#` | `ip dhcp pool NAME` (router) |
| Line config | `NAME(config-line)#` | `line console 0` |
| VLAN config | `NAME(config-vlan)#` | `vlan ID` |
| PC console | `NAME>` | session start (PCs) |

`exit` walks up one level (on PCs/EXEC it closes the console); `end` jumps
to privileged EXEC; `do CMD` runs an EXEC command from config modes.

## 2. Parsing

* Keywords match case-insensitively and may be abbreviated to any unique
  prefix among the choices at that position; ambiguity is reported
  (`% Ambiguous command: "wo"`).
* `?` lists the keywords and placeholders valid at that point, with
  descriptions; a complete command adds `<cr>`. `wo?` performs prefix help.
* Invalid input reports with a caret under the first bad word:
  `% Invalid input detected at '^' marker.`
* Incomplete commands report `% Incomplete command.` plus the available
  continuations.
* Tab completion extends the last word to the unique candidate (appending a
  space) or to the longest common prefix (showing candidates).

## 3. Command set (phase 1)

**EXEC (both privilege levels unless noted)**
`enable`, `disable` (priv), `exit`/`logout`/`quit`, `show version`,
`show interfaces [IF]`, `show ip interface brief`, `show running-config`
(priv), `show startup-config` (priv), `show ip route` (router),
`show arp`/`show ip arp` (router/PC), `show mac address-table` (switch,
both hyphenations), `show vlan brief` (switch),
`show ip dhcp binding` (router), `show ip host table` (router), `ping ADDR`,
`terminal length N` (accepted, no paging), `write [memory]` (priv),
`copy running-config startup-config` (priv), `erase startup-config` (priv),
`reload` (priv).

**Global config**
`hostname NAME`, `enable secret PW`, `enable password PW`,
`no enable secret|password`, `ip route DST MASK NEXT` (next hop address or
outgoing interface), `no ip route DST MASK`, `interface IF`,
`ip dhcp pool NAME` (router), `no ip dhcp pool NAME` (router),
`ip host NAME ADDR` (router), `no ip host NAME` (router),
`line console 0`, `vlan ID` (switch), `no vlan ID` (switch), `end`,
`exit`, `do CMD`.

**Interface config**
`ip address ADDR MASK`, `no ip address`, `shutdown`, `no shutdown`,
`description TEXT`, `no description`, `duplex auto|full|half`,
`speed auto|10|100|1000`,
switch: `switchport mode access|trunk`,
`switchport access vlan ID`, `switchport trunk allowed vlan
all|LIST|add LIST|remove LIST`, `switchport trunk native vlan ID`.

**DHCP pool config (router)**: `network ADDR MASK`,
`default-router ADDR`, `dns-server ADDR`, `lease DAYS [HOURS [MINUTES]]`.
The pool skips the router's own configured interface addresses in the
configured subnet. One pool per stack is supported; the pool name is
cosmetic metadata for `show running-config`.

**Line config**: `password PW`, `login`, `no login`,
`exec-timeout MIN` (accepted), `no exec-timeout`.

**VLAN config**: `name NAME`.

**PC console** (Packet Tracer-style)
`ipconfig [/all]`, `ipconfig /ip ADDR MASK [/gw GW]`, `ipconfig /dg GW`,
`ipconfig /dns ADDR`, `ipconfig /dhcp`, `nslookup NAME [SERVER]`,
`ping ADDR|NAME` (Windows-format output, uses the first DNS A record for names), `arp [-a]`,
`show interfaces`.

`ipconfig /dhcp` performs a complete DISCOVER/OFFER/REQUEST/ACK exchange
against the configured DHCP pool, applies the lease to the interface,
installs a default route, and records the first advertised DNS server.
`nslookup` sends a real UDP/53 query; the default server is the PC's
configured DNS server, or `SERVER` can override it.

## 4. Ping behavior

* Router/switch: IOS presentation —
  `Sending 5, 100-byte ICMP Echos to A.B.C.D, timeout is 2 seconds:` then
  marks (`!` reply, `.` timeout, `U` unreachable), then
  `Success rate is N percent (R/S), round-trip min/avg/max = a/b/c ms`.
* PC: Windows presentation — `Reply from …: bytes=32 time=Xms TTL=Y` /
  `Request timed out.` / `Destination host unreachable…`, then
  `Packets: Sent = S, Received = R, Lost = L (P% loss)`.
* The ping actually drives the simulation (`run_quiescent`); results come
  from ICMP exchanges, not from checks.

## 5. Configuration persistence

* Running state is authoritative. `show running-config` renders IOS lines
  from state. `copy run start` stores those lines; `show startup-config`
  displays them; `erase startup-config` clears them.
* `reload` resets the device to factory state, then applies the stored
  startup lines through the same interpreter (quiet mode). If no startup
  config was saved, the device boots empty — exactly like real hardware.
* `enable secret` is stored as entered in phase 1 and rendered verbatim in
  `show running-config` (a documented deviation: IOS renders a hash).
  Hashed secrets are planned with the AAA workstream.

## 6. Known deviations from IOS (deliberate, phase 1)

* No `do`-less config EXEC, no pager, no `--More--`.
* Ethernet negotiation uses the configured cable rate as a ceiling.
  Duplex disagreement disables delivery. Collision backoff is not modeled.
* Interface name abbreviation accepts the common forms (`fa0/1`, `gi0/1`,
  `g0/0`, `s0/0/0`); exotic forms are not resolved.
* Layer 2 profiles omit SVI configuration. Multilayer profiles list configured VLAN interfaces.
* Console password prompt is echoed (no terminal raw mode in the headless
  console yet); the logic (Password: → Bad secrets) is implemented.

## 7. Tests

* Parser: exact/abbreviated/ambiguous/param binding, caret placement,
  strict IPv4 parsing (`sund-ios` unit tests).
* PC console: `ipconfig` address + gateway application, invalid-address
  error (`tests/pc_ipconfig.rs`).
* DHCP/DNS through the console: pool setup, `ipconfig /dhcp`, `nslookup`,
  and running-config round-trip (`tests/dhcp_dns_cli.rs`).
* Topology loading via the CLI path (`sund-topology` tests).

## Campus lab commands

On a router enter the following from global configuration. The local
subinterface number may differ from the VLAN carried on the wire.

```text
interface GigabitEthernet0/0
 no shutdown
 exit
interface GigabitEthernet0/0.11
 encapsulation dot1Q 10
 ip address 10.0.10.1 255.255.255.0
 exit
interface GigabitEthernet0/0.22
 encapsulation dot1Q 20 native
 ip address 10.0.20.1 255.255.255.0
 exit
```

On the switch configure the router-facing port with `switchport mode trunk`,
`switchport trunk allowed vlan 10,20` and `switchport trunk native vlan 20`.
Allowed lists accept all, none, replacement lists, add and remove.
Verify using `show interfaces trunk` and router `show ip interface brief`.
A physical parent must be enabled. Only one native unit per parent is supported.

On access ports use `switchport port-security`, then
`switchport port-security maximum 2` and optionally
`switchport port-security violation restrict`. The default shutdown action
disables the port on violation. Recover with shutdown followed by no shutdown.
Use `show port-security` for learned counts and violations.

Static IPv4 routes accept a final administrative distance from 1 through 254.
Compare `show ip route` before and after shutting down the primary interface.
The [executable labs](../../crates/sund-app/tests/campus.rs) include negative
connectivity checks and reopening a graded exercise.

## Common spanning tree

Switch EXEC accepts `show spanning-tree`. Global configuration accepts
`spanning-tree priority N` for multiples of 4096 from 0 to 61440 and
`no spanning-tree priority` restores 32768. Interface configuration accepts
`spanning-tree cost N` from 1 through 200000000 and `no spanning-tree cost`
restores automatic cost. The next virtual tick applies the election.
Global priority syntax is Sund's common-tree extension. Interactive switch and router sessions derive separate
command tries from registered handler capabilities for matching, help and
completion. See [the lab](../../labs/README.md).

## Switching and dynamic routing labs

The parser resolves abbreviated literal tokens before dispatch. Parameter
values keep their entered spelling. The following commands operate on live
protocol state and replay through the existing configuration loader.

| Context | Commands |
|---|---|
| Switch global | `spanning-tree mode stp\|rstp\|pvst\|rapid-pvst`, `spanning-tree vlan N priority P` in a per-VLAN mode |
| Switch interface | `channel-group N mode active\|passive`, `no channel-group`, `[no] ip dhcp snooping trust` |
| Switch global | `[no] ip dhcp snooping`, `[no] ip dhcp snooping vlan N` |
| Switch verification | `show spanning-tree [vlan N]`, `show etherchannel summary`, `show ip dhcp snooping [binding]` |
| Router global | `router rip` enters config-router mode. `no router rip` removes learned paths |
| Router RIP | `version 2` enables updates, `[no] network A.B.C.D` selects interfaces by major network |
| Router verification | `show ip protocols`, `show ip route` including R entries and distance/metric |

Use [the labs](../../labs/README.md) to reproduce failure and recovery.
The `stp` and `rstp` common mode names are Sund extensions. Changing
between common and per-VLAN operation clears VLAN priority overrides.

## Multilayer switches and IPv6

On profiles 16, 17 and 18, `interface vlan N` and `interface VlanN` select
a dual-stack SVI. Apply `ip address`, `ip helper-address`, `ip access-group` and
`no shutdown` in this mode. `ip routing` enables forwarding. Static routes
and RIPv2 use the same commands as routers. Verify with `show ip interface
brief`, `show ip route`, `show ip arp` and `ping`.

Routers and multilayer switches accept `ipv6 unicast-routing`, interface `ipv6 address ADDRESS/LEN`
and global `ipv6 route NETWORK/LEN NEXT_HOP`. A router needs the
egress interface for a link-local gateway, for example
`ipv6 route 2001:db8:2::/64 Gi0/0 fe80::2`. Use the corresponding
`no` forms. Repeat the interface command to add addresses, remove one with
`no ipv6 address ADDRESS/LEN` or clear all with `no ipv6 address`. On a
subinterface configure dot1Q encapsulation first. Use `ipv6 mtu 1280`,
`ipv6 nd ra lifetime 180`, `ipv6 nd ra interval 30` and
`ipv6 nd ra suppress all` to exercise MTU and discovery behavior.
The simulated IPv6 MTU ranges from 1280 to 4294967295 bytes and defaults to 1500.
Larger values allow testing jumbo paths independently of physical Ethernet hardware.
The corresponding `no` commands omit numeric values. A lifetime of zero withdraws
the default router while keeping the advertised prefix available.
Each configured global /64 is advertised by default. The command
`ipv6 nd prefix 2001:db8:3::/64 240 120` sets valid and preferred lifetimes
in seconds for a matching interface prefix. The preferred lifetime cannot
exceed the valid lifetime. Use `no ipv6 nd prefix 2001:db8:3::/64` to
restore defaults.
PCs accept `ipconfig /ipv6 ADDRESS/LEN`, `ipconfig /gw6 ADDRESS` and
`ipconfig /auto6`. Both support `ping ADDRESS`, `show ipv6 interface brief`,
`show ipv6 route` and `show ipv6 neighbors`.

For automatic addressing, `show ipv6 interface brief` lists assigned
addresses and reports tentative, duplicate, preferred or deprecated status. After resolving a conflict,
retry `ipconfig /auto6`.

### Packet diagnostics

From a PC run `tracert ADDRESS`. Router consoles use `traceroute ADDRESS`.
Both send ICMP echo with increasing hop limits up to 30. An asterisk
indicates no matching reply. Use `ping 2001:db8:2::10 size 1400` for a
single IPv6 size probe. The range is 52–65535 bytes including the IP header.
A global unicast probe larger than the local MTU uses IPv6 source
fragmentation. A probe that fits locally can elicit Packet Too Big from
a downstream router with a smaller MTU.

IPv4 ping accepts optional keywords in this order.

```text
ping ADDRESS [repeat N] [size BYTES] [source ADDRESS] [timeout SECONDS] [ttl N] [df-bit]
```

Use `ip mtu 400` on a routed interface and compare `ping 10.2.0.10 size 900`
with `ping 10.2.0.10 size 900 df-bit` across it. Restore with `no ip mtu`.
On PCs, `arp probe ADDRESS` checks for conflicts and `arp announce` advertises
the current IPv4 address. Live changes via `ipconfig /ip` probe the candidate
and retain the previous settings on conflict. Configuration replay skips
these synchronous probes.

A router can condition a static route on a physical link.

```text
track 7 interface Gi0/1 line-protocol
ip route 172.16.0.0 255.255.0.0 192.0.2.1 10 track 7
end
show track
show ip route
```

### OSPFv2

On routers and multilayer switches use `router ospf N`, then
`router-id A.B.C.D` and `network ADDRESS WILDCARD area NUMBER`.
Remove a network or process by prefixing its command with `no`.
Configure the process before setting `ip ospf cost 1–65535` on an
interface. Reset with `no ip ospf cost`. Inspect the process with
`show ip ospf`, `show ip ospf neighbor` and `show ip ospf database`.
Use `show ip ospf neighbor detail` to inspect the request list and
retransmission queue. Both should drain after convergence.
Installed O routes have administrative distance 110. Extended ACLs
accept `ospf` for IPv4 protocol 89.

For a broadcast election, use `ip ospf network broadcast` and
`ip ospf priority N` on each participating interface. Priority 0 excludes
the router from election. The maximum is 255 and `no ip ospf priority`
restores 1. Inspect DR and BDR interface addresses with `show ip ospf`.
`show ip ospf database` lists Network-LSAs and attached router IDs.

After enabling the process, use interface command
`ip ospf network point-to-multipoint` for a shared subnet.
`ip ospf network point-to-point` or `no ip ospf network` restores the default.
Set `ip ospf hello-interval N` and `ip ospf dead-interval N` independently
on each transit interface (1–65535 virtual seconds). Use
`no ip ospf hello-interval` or `no ip ospf dead-interval` to restore the
respective 10 or 40 second default. Set the dead interval longer than
the Hello interval to avoid repeated expiry. Every peer needs matching
values. A mode or timer change restarts discovery on that interface.
`show ip ospf` lists multipoint interfaces and timer overrides.

In OSPF router configuration, `passive-interface Gi0/0` keeps the selected
prefix advertised while suppressing Hellos and neighbor formation.
Use `show ip ospf` to list passive interfaces and
`no passive-interface Gi0/0` to resume discovery.

### Layer 2 EtherChannel

Use `channel-group N mode active` or `passive` for LACP, `desirable` or
`auto` for PAgP, and `on` for a static group. Remove membership with
`no channel-group`. Members must share local protocol, speed and VLAN
settings. Group numbers are local to each switch.

Create the first member before entering `interface Port-channel1`,
`interface port-channel 1` or `interface Po1`. Use that interface for
switchport access, trunk, native and allowed VLAN settings or
`spanning-tree cost`. Configuration is stored on the members so
the surviving links retain it on failover. Group shutdown is independent
of individual member shutdown. Removing the last member removes the group.
Inspect state with `show interfaces Po1` and `show etherchannel summary`.

`show lacp neighbor` and `show pagp neighbor` report the last received
partner system, physical port number, group key, advertisement age and
synchronization state. A silent link ages out after three virtual seconds.
The spanning-tree, trunk, VLAN and MAC tables use the logical Po name
while the member summary continues to list physical ports.

On an LACP port-channel, `port-channel min-links 2` suspends local
forwarding when fewer than two members synchronize. Negotiation continues
so the bundle can recover. `no port-channel min-links` restores the default
of one. The threshold takes effect on the next selection tick and persists
in the saved configuration.

### DHCPv6

`ipv6 dhcp pool NAME` opens pool configuration. Set `address prefix NETWORK/64`
and attach the pool with `ipv6 dhcp server NAME` on a router interface.
Use `no ipv6 dhcp server NAME` to detach it and `no ipv6 dhcp pool NAME`
to delete the pool and bindings. Check prefix and interface status with
`show ipv6 dhcp pool`. Inspect active leases with
`show ipv6 dhcp binding`. PC consoles support `ipconfig /dhcp6` and
`show ipv6 dhcp interface`. Manual IPv6 configuration cancels the client.

### IPv4 NAT on routers

Use `ip nat inside` and `ip nat outside` in interface or subinterface
mode. In global configuration use `ip nat inside source static LOCAL GLOBAL`
for each one-to-one mapping and `ip nat inside source list ACL interface IFACE overload`
for one interface overload rule per router. Each accepts its corresponding
`no` form. The ACL number selects traffic for translation.

Inspect mappings with `show ip nat translations` and roles and counters
with `show ip nat statistics`. Privileged `clear ip nat translation *`
clears dynamic entries. See the [worked lab](../../labs/README.md).

### Routed campus ports

On multilayer switches, use `no switchport` on each physical port before
assigning IPv4 and IPv6 addresses. To form a routed bundle, join unnumbered
routed members to one channel group, then assign the addresses to the
Port-channel. Remove addresses before converting back with `switchport`
or removing the final member. Use `show ip interface brief`, `show ipv6
interface brief`, `show interfaces Po1` and `show etherchannel summary`.
The [dual-stack exercise](../../labs/routed-bundle.sund) uses static routes.

### Ethernet, monitoring and access controls

| Context | Commands | Observed behavior |
|---|---|---|
| Ethernet interface | `speed auto`, `speed 10`, `speed 100`, `speed 1000`, `duplex auto`, `duplex full`, `duplex half` | Hardware and link rate cap serialization. Conflicting forced settings suppress traffic. Half-duplex queues share transmission time. |
| Switch interface | `mtu 9000`, `no mtu` | Explicit 1500–9216 byte Ethernet payload limit. Unset preserves existing labs with larger payloads. |
| Access interface | `switchport port-security mac-address 0200.0000.0001`, `switchport port-security mac-address sticky` | Fixed authorization or persistent source learning. Check `show port-security address`. |
| Secured interface | `switchport port-security violation protect`, `switchport port-security aging time 5`, `switchport port-security aging type inactivity` | Protect drops without counting violations. Restrict counts. Shutdown disables. Time is in minutes and applies to dynamic secure addresses. Default aging type is absolute. |
| Global | `mac address-table static 0200.0000.0001 vlan 1 interface Fa0/1` | Pin unicast forwarding. Repeat with `no` to release. |
| Global | `ip dhcp snooping information option`, `ip arp inspection vlan 1` | Opt into Option 82 insertion and DAI. Configure DHCP snooping globally and per VLAN first. |
| Switch interface | `ip dhcp snooping limit rate 10`, `ip arp inspection trust`, `ip verify source`, `ipv6 nd raguard` | DHCP packets per second, ARP trust, binding validation and RA filtering. Inspect with `show ip dhcp snooping binding`, `show ip arp inspection`, `show ip verify source`, `show ipv6 nd raguard`. |
| Switch interface | `storm-control broadcast level pps 100`, `storm-control action shutdown` | Independent broadcast, multicast and unknown unicast buckets per virtual second. Use `unicast` for unknown unicast. Default action filters excess. Cycle shutdown for manual recovery. Inspect with `show storm-control`. |
| Global and physical interface | `cdp run`, `lldp run`, `no cdp enable`, `no lldp transmit`, `no lldp receive` | Enable discovery globally, then optionally suppress per port. Inspect `show cdp neighbors detail` and `show lldp neighbors detail`. |
| Global | `monitor session 1 source interface Fa0/1 both`, `monitor session 1 destination interface Fa0/3` | Local physical mirror. Use `rx`, `tx` or `both`. Inspect `show monitor session 1`. Release the isolated destination with `no monitor session 1`. |
| Global | `ip igmp snooping`, `ipv6 mld snooping` | Passive listener learning. Inspect `show ip igmp snooping groups` and `show ipv6 mld snooping groups`. |

### Multicast querier

Enable `ip igmp snooping` and set `ip igmp snooping querier address 10.0.0.5`.
For IPv6 use `ipv6 mld snooping` and `ipv6 mld snooping querier address fe80::5`.
Remove either querier with `no ip igmp snooping querier` or
`no ipv6 mld snooping querier`. General queries use the configured source
across forwarding VLANs every 125 virtual seconds. A lower source suppresses
local queries in that VLAN and family for 255 seconds.

Use `show ip igmp snooping groups` or `show ipv6 mld snooping groups` for
reporter MACs, INCLUDE or EXCLUDE sources and remaining lifetimes. Reports
refresh the reporter timer. Each source expires 260 seconds after its own refresh.
On Leave or empty INCLUDE, an active querier sends two group queries one
second apart. A new report cancels the pending retry for that reporter.
Without a refresh the listener expires after two seconds.
Unknown groups flood. Each switch tracks up to 8192 memberships and falls
back to any-source reception above 1024 sources per reporter and group.

### VTP laboratory authentication

Use `vtp password WORD` on both Sund peers, `show vtp status` for
authentication failures and `no vtp password` to disable the profile.
Use disposable lab passwords only. Running configuration, history and
saved topologies can contain the password in plain text.
