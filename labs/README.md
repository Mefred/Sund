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
