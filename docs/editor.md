# Using the Sund editor

## Create a routed lab

1. Choose New. Drag two PCs, a compact switch and a 2911 router onto the grid.
2. Connect PC0 Fa0 to SW0 Fa0/2, SW0 Gi0/1 to R0 Gi0/0, and R0 Gi0/1 to PC1 Fa0.
   In the browser, choose Cable and pick an interface at each end.
   On desktop, select a device, click its free interface in the inspector,
   select the other device and click its free interface. The native Cable
   tool and browser Auto-select option choose the first available Ethernet ports.
3. Select R0 and enter the following commands one line at a time.

```text
enable
configure terminal
interface Gig0/0
ip address 10.0.0.1 255.255.255.0
no shutdown
exit
interface Gig0/1
ip address 10.0.1.1 255.255.255.0
no shutdown
end
```

4. On PC1 enter `ipconfig /ip 10.0.1.2 255.255.255.0 /gw 10.0.1.1`.
   On PC0 enter `ipconfig /ip 10.0.0.2 255.255.255.0 /gw 10.0.0.1`.
5. On PC0 enter `ping 10.0.1.2`. Look for four replies. Inspect the ICMP
   transmissions on each hop. The IP destination stays constant while
   the Ethernet addresses change across the router.
6. Save the lab as a .sund file, reopen it and repeat the ping.

Use Tab to complete a command and Up/Down for history. Enter `?` for
contextual help. A terminal session stays with its device while switching
between devices. The browser uses standard text input and clipboard
shortcuts. Native Ctrl/Cmd+C copies console output and Ctrl/Cmd+V pastes
into the input.

## Traffic and editing

Normal console pings run to completion. Play or Run replays the captured
events. Shift+Enter on a numeric ping queues probes for manual execution.
Step selects the next logged event or advances one scheduler event when
caught up. Playback speed changes presentation time. The inspector reports
actual simulated transmission times. The browser retains up to 1,200 events,
with up to 600 new entries returned per worker response.

Drag empty space to pan and scroll to zoom. Hold Shift when selecting
multiple devices. In the browser, Shift-drag selects a rectangle. Click
the zoom percentage to fit the topology. Duplicates retain configuration
and internal links, so assign new IP addresses before joining the networks.
Undo and redo cover editor actions. Console commands have separate history.
Structural edits rebuild the network and clear transient traffic, ARP
tables and learned MACs. Moving devices preserves these. Avoid editing
the topology while stepping a packet.

## Practice activities

In the browser choose Activity, enter instructions and add a weighted objective.
Use the topology device name and, for interface checks, the IOS interface name.
A prerequisite is the number of an earlier objective. Save the objectives
before grading. Replacing them resets recorded progress. Grade saved activity
runs checks on a copy and displays points and hints. The native editor offers
Grade activity for attached exercises. Save the lab again to retain attempts
and best score. Local rules and progress are editable by anyone with the file.

## Files and privacy

Open accepts .sund, .sbf and the [supported PT subset](compatibility/pkt-import.md).
Import diagnostics identify skipped devices and features. Use Save for JSON or
the .sbf button for binary. In the native dialog type a filename ending
in .sbf to select binary. A saved document contains device configuration and positions.
A PC's current DHCP-assigned address is saved as a static configuration.
Runtime leases, open prompts, packet history and pending events are transient.

The browser caches the last document in local storage where available.
Use Save for durable copies. File URLs and private browsing may restrict
storage. Configuration can include plaintext lab passwords. Use fictional
credentials and clear browser site data on shared machines.

## Validation

Run these commands from the repository root after building the web edition.
Use a separate terminal for the static server in the README.

```sh
cargo test --workspace --locked
cargo check --locked --workspace --exclude sund-gui --exclude sund-cli --target wasm32-unknown-unknown
npm install --no-save playwright
npx playwright install chromium
node web/test.cjs
SUND_URL="file://$PWD/target/Sund.html" node web/test.cjs
node web/profile.cjs
```

The profile measures a worker round trip for a four-probe ping, rendering
the demo with 197 additional isolated PCs, pan updates and frame intervals.
Use the same browser, display and hardware for comparisons. It does not
measure large broadcast domains or maximum simulation throughput.

## Redundant links

Try the [graded triangle](../labs/README.md). Switch links start blocked.
Use **+60s** to process pending work in a bounded interval. Large labs can
hit the 20,000-event limit first and display a warning. Filter by STP to
inspect BPDUs and role changes. A blocked interface can still report physical
link up. Structural edits rebuild the lab, so use terminal shutdown commands
to observe a live failure.
