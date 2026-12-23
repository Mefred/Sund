# Redundant campus

[Open the exercise file](triangle.sund) in either editor. The browser also
offers **STP · Redundant campus** in the workspace inspector when nothing is
selected. In GPUI start an empty document and choose **STP lab**. The two
PCs already have addresses on 192.0.2.0/24. Keep all five cables connected.

![Sund showing the alternate path and STP traffic](../docs/triangle.png)

1. Press **+60s**. Run `show spanning-tree` on each switch and identify the
   root. Compare bridge IDs and costs. PC0 should reach PC1 with
   `ping 192.0.2.2`. The exercise initially awards four connectivity points.
2. Elect SW0 as root by changing only its bridge priority. Use a multiple of
   4096 smaller than SW1's 8192. For example, run these commands on SW0.

   ```text
   enable
   configure terminal
   spanning-tree priority 4096
   end
   ```

3. Press **+60s**, then run `show spanning-tree` on SW2. Fa0/2 should be
   the forwarding root port and Fa0/1 the blocking alternate. Filter events
   by STP and check the advertised root, sender and cost. The browser marks
   held endpoints in amber. Grade the activity for a score of 10/10.
4. Shut down SW2 Fa0/2. Ping immediately to observe the outage. Step through
   listening and learning or press **+60s**. The remaining path through SW1
   should now forward traffic with cost 38. Restore the interface using
   `no shutdown`, advance again and verify recovery.
5. Try `spanning-tree cost 100` on SW2 Fa0/2. The direct link should lose
   to the two-hop path. Restore automatic cost using `no spanning-tree cost`.
6. Save as .sbf and reopen. Allow the bridges to converge again. The file
   keeps configuration, objectives and progress. Runtime tables start fresh.

The instructor checks cover the elected bridge, the alternate interface and
simulated connectivity. They do not enforce every edit restriction. Grading
advances pending events up to 60 virtual seconds on a private copy of a
bridged network, then evaluates objectives in order. The live clock stays put.

## Headless verification

```sh
cargo test -p sund-app --test tree
cargo run -p sund-cli -- convert labs/triangle.sund /tmp/triangle.sbf
cargo run -p sund-cli -- grade /tmp/triangle.sbf
cargo run -p sund-cli -- ping /tmp/triangle.sbf --from PC0 --to 192.0.2.2
```

The CLI grade command prints an evaluation and leaves the file unchanged.

## Dual uplink

Open [bundle.sund](bundle.sund). SW1 has two passive members and the
cables cross. On SW0 enter the following commands.

```
enable
configure terminal
interface Fa0/1
channel-group 1 mode active
exit
interface Fa0/2
channel-group 1 mode active
end
show etherchannel summary
```

Advance time with **+60s** and repeat the show command. Both members
should report bundled. Ping 192.0.2.2 from PC0, shut down either member,
advance time and repeat. Two passive ends should stay suspended.
Two active members in group 1 earn six points. Connectivity earns four.
Use `show interfaces Po1` to see the operational count.

### PAgP and logical interfaces

Open [pagp.sund](pagp.sund) and repeat the commands above with
`channel-group 1 mode desirable` on both ports. SW1 uses auto.
Check for 2/2 bundled members and a score of 10/10. In global
configuration on SW0 enter `interface port-channel 1`, then
`shutdown`. Advance time and check the peer with `show interfaces Po2`.
Restore SW0 with `no shutdown` on Po1, advance time and retry the ping.
For a negative test, configure both SW0 members in auto mode.

## Three-hop branch

Open [rip.sund](rip.sund). Try pinging 10.2.0.10 from PC0 before and
after configuring all three routers.

```
enable
configure terminal
router rip
version 2
network 192.0.2.0
network 10.0.0.0
end
show ip protocols
```

Advance time and run `show ip route` on R0. Expect 10.2.0.0/24 via
192.0.2.2 with distance 120 and metric 2. On R2 remove the LAN with
`no network 10.0.0.0` under `router rip`. Check the withdrawal and repeat
the ping. The activity grades reachability. Automated tests also verify
route origin, timeout, ACL filtering and replay.

## Trusted DHCP uplink

Open [relay.sund](relay.sund). Configure `ip helper-address 192.0.2.2` on
R0 Gi0/0. Enable `ip dhcp snooping` and `ip dhcp snooping vlan 1` on SW0.
Request a lease with `ipconfig /dhcp` on PC0. Verify that replies drop,
then apply `ip dhcp snooping trust` to SW0 Gi0/1 and request again.
Check `show ip dhcp snooping binding` for PC0 on Fa0/1 and ping
`library.example`. The grader performs a fresh exchange in a private copy.

Run the switching, snooping and routing regressions together with
`cargo test -p sund-app --test tree --test relay --test rip`.

## Campus core

Open [svi.sund](svi.sund). The access ports and host gateways are already
configured. On SW0 enter the following commands.

```
enable
configure terminal
interface vlan 10
ip address 10.1.0.1 255.255.255.0
no shutdown
exit
interface vlan 20
ip address 10.2.0.1 255.255.255.0
no shutdown
end
show ip interface brief
```

Grade the lab. Local gateway connectivity earns 3/10. Enter
`configure terminal`, `ip routing` and `end`, then run `show ip route`.
Both connected networks should be present. PC0 should now receive replies
from 10.2.0.10 and earn 10/10. Shut down Fa0/2 and verify that the VLAN
20 route disappears. Restore the port and repeat the ping.

## IPv6 branch

Open [ipv6.sund](ipv6.sund). PC0 can reach 2001:db8:1::1 for 2/10.
On each router enter `enable`, `configure terminal` and
`ipv6 unicast-routing`. Add the corresponding route and finish with `end`.

| Router | Route |
|---|---|
| R0 | `ipv6 route 2001:db8:2::/64 2001:db8:12::2` |
| R1 | `ipv6 route ::/0 2001:db8:12::1` |

Run `ping 2001:db8:2::10` on PC0. Inspect the NDP and ICMPv6 events.
The request reaches PC1 with hop limit 62. Use `show ipv6 neighbors` on R0
to compare the LAN and transit neighbors. Grade again for 10/10.

For a second exercise enter `ipconfig /auto6` on PC0. Verify the generated
address with `show ipv6 interface brief`, inspect the learned default route
with `show ipv6 route` and repeat the ping. Saving preserves the automatic
configuration request. Reopening schedules fresh discovery.

To reproduce a conflict, copy the generated address with its /64 prefix.
On R0, configure that address on Gi0/0 with `ipv6 address ADDRESS/64`.
Repeat `ipconfig /auto6` on PC0. Verify the duplicate warning and the
absence of a default route. Remove the conflicting address on R0 with
`no ipv6 address ADDRESS/64` and repeat `ipconfig /auto6` on PC0.
The ping to PC1 should succeed again.

Run `cargo test -p sund-app --test svi --test ipv6` for the automated versions.

### IPv6 transport and address lifetimes

Start with the routes from [IPv6 branch](#ipv6-branch) installed. Keep the
original address on Gi0/0 of R0. In the PC0 console run the following.

```text
tracert 2001:db8:2::10
ping 2001:db8:2::10 size 8192
```

Expect PC1 on hop 3. Inspect the packet timeline for IPv6 fragments.
Compare identification and byte offsets across both links. Each router
forwards the fragments independently. The destination reassembles the
request and generates a new echo reply.

For the socket exercises, run `cargo test -p sund-app --test ipv6 link_local_transport`
and `cargo test -p sund-app --test ipv6 jumbo_udp`. The first test uses
zone 2 on R0 and zone 1 on R1 for the same link. The second configures
1,200,000-byte router MTUs and 2,000,000-byte link queues, reopens the
saved lab and configures the PC MTUs through the Rust API. It verifies
a 1,048,577-byte UDP echo, reduces
the R0 egress MTU to 90000 and checks that the next oversized send fails
locally after Packet Too Big feedback. On the same path, a 120,000-byte
urgent TCP write triggers resegmentation. A read requesting 130,000 bytes
stops at the urgent boundary. The next read returns the four bytes `tail`.

In privileged EXEC on R0, add a second advertised prefix.

```text
configure terminal
interface Gi0/0
ipv6 address 2001:db8:3::1/64
ipv6 nd prefix 2001:db8:3::/64 240 120
end
```

Run `ipconfig /auto6` and `show ipv6 interface brief` on PC0. Look for a
preferred address on each /64. Save as SBF, reopen and advance a few
seconds for fresh discovery. In interface configuration on R0, enter
`ipv6 nd ra suppress all`. Advance 180 seconds. The first address should
expire and the second should be deprecated. The second address stays
usable on the LAN until its 240-second valid lifetime expires. Restore
advertisements with `no ipv6 nd ra suppress all` and repeat discovery.

The Rust tests exercise socket behavior that the PC console does not
expose. Run these from the repository root.

```sh
cargo test -p sund-devices --lib tcp::options
cargo test -p sund-devices --test transport
cargo test -p sund-app --test ipv6
```

The TCP tests include a 200,000-byte transfer through a scaled receive
window, selective repair of two holes across sequence wrap, and a
90,000-byte IPv6 stream through a 1280-byte transit MTU.

### [OSPF branch](ospf.sund)

R0, R1 and R2 have addressed links. On each router enter the following.

```
enable
configure terminal
router ospf 1
network 0.0.0.0 255.255.255.255 area 0
end
```

Advance simulation by 60 seconds. On R1 check for two Full neighbors
with `show ip ospf neighbor detail`. On R0 check `show ip route` for
`O    10.2.0.0/24 [110/3] via 192.0.2.2`. Ping 10.2.0.10 from PC0.
The installed OSPF route earns six points and connectivity earns four.
Remove the process with `no router ospf 1` in global configuration
on R1, advance past the dead interval and check route withdrawal.

### [Stateful DHCPv6](dhcp6.sund)

The routers have static IPv6 routes. PC0 starts without an address. On
R0, create one pool for the client LAN and attach it to the LAN interface.

```
enable
configure terminal
ipv6 dhcp pool LAN
address prefix 2001:db8:1::/64
exit
interface Gi0/0
ipv6 dhcp server LAN
end
```

On PC0 choose **DHCPv6** or enter `ipconfig /dhcp6`. Check
`show ipv6 dhcp interface` and `show ipv6 route`. Compare the address
with `show ipv6 dhcp binding` on R0. A matching lease earns six points.
Ping `2001:db8:2::10` for the remaining four. Filter events by DHCPv6
to see Solicit, Advertise, Request and Reply.

For a failure exercise remove the service with `no ipv6 dhcp server LAN`
on Gi0/0. Advance three 60-second intervals and inspect Renew and Rebind
traffic and lease expiry. Restore the service and advance another interval.
Check that PC0 acquires a lease again. Saving stores the configuration
and reopening repeats discovery.

### [Inside source NAT and overload](nat.sund)

PC2 has no default gateway. First ping 198.51.100.10 from PC1 and observe
the failed return path. On R0, enter the following commands.

```text
enable
configure terminal
interface Gi0/0
 ip nat inside
 exit
interface Gi0/1
 ip nat outside
 exit
access-list 1 permit 10.1.0.0 0.0.0.255
ip nat inside source list 1 interface Gi0/1 overload
end
```

Ping PC2 from PC0 and PC1. Run `show ip nat translations` on R0 before
60 virtual seconds pass. Both PCs use 198.51.100.1 with different ICMP
identifiers. Grade now for 5/10. The check requires four replies and a
matching dynamic entry for the new PC1 probe. Grading runs on a copy.

```text
configure terminal
ip nat inside source static 10.1.0.10 198.51.100.20
end
show ip nat translations
show ip nat statistics
```

PC0 now has a static address. From PC2, ping 198.51.100.20 and grade again
for 10/10. The second check scores reachability of the alias. Inspect ARP
and NAT events to see R0 answer for the alias and translate the destination.
Use `clear ip nat translation *` to remove dynamic sessions while keeping
the static mapping. Save as SBF and reopen to repeat with empty session tables.

### [OSPF shared transit](multipoint.sund)

R0, R1 and R2 share a single switched subnet. On each router, enter the
commands below. Select Gi0/1 on R0 and Gi0/0 on R1 and R2.

```text
enable
configure terminal
router ospf 1
 network 0.0.0.0 255.255.255.255 area 0
 exit
interface Gi0/1
 ip ospf network point-to-multipoint
 end
show ip ospf neighbor detail
show ip route
```

Advance simulation time until both neighbors reach Full on each router.
On R0, check for 10.2.0.0/24 via 192.0.2.3 and 10.3.0.0/24 via 192.0.2.2.
Each OSPF route earns three points. Pinging 10.2.0.10 from PC0 earns four.

Disconnect R1 from SW0 and advance 45 seconds. R0 should lose the route
to 10.3.0.0/24 while PC0 can still ping PC1. Reconnect R1 and watch its
adjacency and route return. Try removing multipoint mode on R0 to see
the single-peer limit and restore it before grading again.

#### Troubleshoot timer mismatch

On R0 Gi0/1, set `ip ospf hello-interval 2` and `ip ospf dead-interval 8`.
Leave the other routers at their defaults. Filter the event log by OSPF
and watch for timer mismatches. R1 and R2 should keep their adjacency.
On Gi0/0 of R1 and R2, set just the Hello interval to 2. The mismatch
with R0 persists until you also set their dead intervals to 8. Advance
time, confirm two Full neighbors per router and repeat the link failure.
The silent peer now expires after roughly eight virtual seconds.

### [OSPF broadcast election](broadcast.sund)

R0 through R3 share SW0. Before advancing time, configure the four routers
using the example below for R1. Substitute the interface and priority from
the table for each router.

| Router | Transit port | Priority | Expected initial role |
|---|---|---:|---|
| R0 | Gi0/1 | 0 | DROther |
| R1 | Gi0/0 | 100 | DR |
| R2 | Gi0/0 | 0 | DROther |
| R3 | Gi0/0 | 50 | BDR |

```text
enable
configure terminal
router ospf 1
 network 0.0.0.0 255.255.255.255 area 0
 exit
interface Gi0/0
 ip ospf network broadcast
 ip ospf priority 100
 ip ospf hello-interval 2
 ip ospf dead-interval 8
 end
```

Advance one minute. On R0 run `show ip ospf`, `show ip ospf neighbor`,
`show ip ospf database` and `show ip route`. R0 forms Full adjacencies
with R1 and R3. R2 stays at 2-Way. The Network-LSA advertised by R1
lists all four router IDs. Despite the 2-Way state, traffic from PC0 to
10.2.0.10 goes directly to R2 at 192.0.2.3.

Grade for four points for the election and transit membership, two per
remote LAN route and two for the ping. Disconnect R1 and advance time.
R3 takes over and the 10.3.0.0/24 route disappears. The other LAN stays
reachable. Reconnect R1. Its higher priority does not displace R3, so
the routes recover but the original election objective stays incomplete.

### Inspect broadcast flooding

After solving the broadcast election lab, select OSPF in the event log.
On R0, change the LAN interface cost and advance time.

```text
configure terminal
interface Gi0/0
 ip ospf cost 12
 end
```

Look for R0's Router-LSA going to 224.0.0.6, followed by R1 sending
the same sequence to 224.0.0.5. R2 should acknowledge to 224.0.0.6.
On R2, `show ip route` should list 10.1.0.0/24 at [110/13] via 192.0.2.1.
After five more seconds, check `show ip ospf neighbor detail` for empty
retransmission queues.

### [OSPF partition recovery](partition.sund)

This preconfigured exercise puts R0 and R1 on SW0 and R2 and R3 on SW1.
Advance one minute to let spanning tree and OSPF converge. Confirm PC0
can ping 10.2.0.10. Remove the cable between the switches' Fa0/5 ports.
Leave all router interfaces connected and advance another 20 seconds.

R1 remains DR on the left and R3 becomes DR on the right. Neither side
has an eligible backup. R0 loses its route to 10.2.0.0/24 and the ping
fails. Reconnect Fa0/5 to Fa0/5 and allow at least a minute for spanning
tree forwarding, election and database exchange. Verify the following.

- All four routers agree on DR 192.0.2.2 and BDR 192.0.2.4.
- Each database shows one active Network-LSA for the joined segment.
- Each leader has three Full neighbors. The other routers have two each.
- The ping succeeds again. Grade to check the final election, routes and
  reachability. The score does not track whether you interrupted the link.

## Switching control plane

Open each file locally, use the named switch consoles and run the activity
grader. Enter configuration commands after `enable` and `configure terminal`.
Return to privileged mode with `end` before verification.

| Graded lab | Changes to make | Evidence to inspect |
|---|---|---|
| [Guard the root](guards.sund) | On SW0 Fa0/1 set `spanning-tree guard root`. On SW1 Fa0/3 set `spanning-tree portfast`. | Advance 60 seconds. Check `show spanning-tree inconsistentports` on SW0 and ping across the surviving path. |
| [Two regional trees](mst.sund) | On SW1 set `spanning-tree mst 1 priority 4096`. On SW2 set `spanning-tree mst 2 priority 4096`. | Compare `show spanning-tree mst configuration` and `show spanning-tree mst`. VLANs 10 and 20 should elect different roots. |
| [Negotiated uplink](trunk.sund) | On SW2 Fa0/1 set `switchport mode dynamic desirable`. Advance 60 seconds. On SW2 Fa0/3 set `switchport access vlan 25`. | Compare `show dtp interface` and `show vtp status` before and after negotiation. Verify a received update and ping PC1 from PC0. |

For a failure drill, enable `spanning-tree bpduguard enable` on a live
switch uplink. Inspect `show interfaces status err-disabled`. Remove the
offending policy or cabling and cycle `shutdown` then `no shutdown`.
For timed recovery configure `errdisable recovery cause bpduguard` globally
and inspect `show errdisable recovery`. A new BPDU can disable the port again.

### Routed campus uplinks

Open [Routed campus uplinks](routed-bundle.sund). The PCs have dual-stack
gateways on Fa0/3. Static routes on the multilayer switches point to missing
next hops. On both switches configure Fa0/1 and Fa0/2 separately with
`no switchport` followed by `channel-group 1 mode active`. On SW0 configure
`interface Port-channel1` with `ip address 10.12.0.1 255.255.255.252` and
`ipv6 address 2001:db8:12::1/64`. Use 10.12.0.2 and 2001:db8:12::2 on SW1.

Advance simulation, inspect `show etherchannel summary` and `show ip route`,
then grade. Disconnect one member and ping 10.2.0.10 and 2001:db8:2::10 from PC0.
Both should remain reachable. Removing the second link withdraws the connected
uplink network. Restore both links before grading for full membership credit.

### Guarded classroom

Open [Guarded classroom](guarded.sund). R0 already relays DHCP requests
and advertises LLDP. On SW0 enter the following commands.

```text
enable
configure terminal
lldp run
ip dhcp snooping
ip dhcp snooping vlan 1
ip arp inspection vlan 1
interface Gi0/1
 ip dhcp snooping trust
 ip arp inspection trust
exit
interface Fa0/1
 switchport port-security
 ip verify source
 ipv6 nd raguard
end
```

Request `ipconfig /dhcp` on PC0, then ping 192.0.2.2. On SW0 compare
`show port-security address` with `show ip dhcp snooping binding` and
inspect `show lldp neighbors detail`. Grade the lab. Disable RA Guard
on Fa0/1 and grade again. The PC can still ping, but the missing protection
costs four points. Re-enable it and remove DHCP trust from the uplink to
see why a fresh lease fails. The grader runs probes on a separate simulation
snapshot, so its packets do not fill the live tables.

### VTP password fault

Open [vtp-auth.sund](vtp-auth.sund). Run the simulation for 65 seconds,
then compare `show interfaces trunk` and `show vtp status` on SW2.
The link negotiates while authentication failures accumulate. Compare the
lab passwords in both running configurations. On SW2 in global configuration
mode enter `vtp password coral`. After 35 seconds the client should have
learned Blue, earning six points. Assign Fa0/3 to access VLAN 25 and check
PC0 can ping 192.0.2.2 for the remaining four points. The checks grade live
learning and connectivity. They do not enforce a specific password.

### Shared Ethernet

Open [hub.sund](hub.sund) and ping 192.0.2.2 from PC0. Select an ICMP
echo request in the event log. Follow the two copies from H0 to PC1 and
PC2. Only PC1 should answer. The activity grades delivery to PC1. To
reproduce simultaneous traffic, run
`cargo test -p sund-app --test physical hub_` for the three-sender
contention, burst, replay and invalid-cabling cases.
