const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
(async () => {
  const native = JSON.parse(
    execFileSync("cargo", [
      "run",
      "-q",
      "-p",
      "sund-app",
      "--example",
      "trace",
    ]),
  );
  const browser = await chromium.launch();
  const page = await browser.newPage({
    viewport: { width: 1440, height: 900 },
  });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("dialog", (d) => d.accept());
  page.setDefaultTimeout(4500);
  const click = (id) => page.click("#" + id);
  const clickDialog = () => page.click("dialog[open] button");
  const device = (i) => page.click('[data-i="' + i + '"]');
  const command = async (line) => {
    await page.fill("#line", line);
    // The same line can already occur in a restored device's history.
    await page.evaluate((line) => {
      const name = active;
      window.commandComplete = false;
      function reply({ data: { request } }) {
        if (
          request.op === "terminal" &&
          request.name === name &&
          request.line === line
        ) {
          worker.removeEventListener("message", reply);
          window.commandComplete = true;
        }
      }
      worker.addEventListener("message", reply);
    }, line);
    await page.press("#line", "Enter");
    await page.waitForFunction(() => window.commandComplete);
    assert.ok((await page.innerText("#output")).includes(line), line);
  };
  try {
    await page.goto(process.env.SUND_URL || "http://localhost:8172");
    await device(0);
    await command("ping 192.168.1.2");
    assert.deepEqual(await page.evaluate(() => ({ ...view, events })), native);
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    for (const [i, [kind, x, y]] of [
      ["pc", 120, 310],
      ["switch", 340, 310],
      ["router", 535, 150],
      ["pc", 790, 310],
    ].entries()) {
      await click("add-" + kind);
      await page.locator("#canvas").click({ position: { x, y } });
      await page.waitForFunction((i) => view.nodes.length === i + 1, i);
    }
    for (const [i, [a, p, b, q]] of [
      [0, "FastEthernet0", 1, "FastEthernet0/2"],
      [1, "GigabitEthernet0/1", 2, "GigabitEthernet0/0"],
      [2, "GigabitEthernet0/1", 3, "FastEthernet0"],
    ].entries()) {
      await click("cable");
      for (const [id, port] of [
        [a, p],
        [b, q],
      ]) {
        await device(id);
        await page.locator("#picker").getByText(port, { exact: true }).click();
      }
      await page.waitForFunction((i) => view.links.length === i + 1, i);
    }
    await device(2);
    for (const cmd of [
      "enable",
      "configure terminal",
      "interface Gig0/0",
      "ip address 10.0.0.1 255.255.255.0",
      "no shutdown",
      "exit",
      "interface Gig0/1",
      "ip address 10.0.1.1 255.255.255.0",
      "no shutdown",
      "end",
    ])
      await command(cmd);
    await device(3);
    await command("ipconfig /ip 10.0.1.2 255.255.255.0 /gw 10.0.1.1");
    await device(0);
    await command("ipconfig /ip 10.0.0.2 255.255.255.0 /gw 10.0.0.1");
    await command("ping 10.0.1.2");
    assert.match(await page.innerText("#output"), /Received = 4/);
    await click("events");
    await page.selectOption("#filter", { label: "ICMP" });
    await page.locator(".row").first().click();
    assert.match(await page.innerText("#details"), /bytes on wire/);
    await click("terminal");
    await page.fill("#title", "Coastal campus");
    await page.press("#title", "Enter");
    await page.waitForFunction(() => view.title === "Coastal campus");
    if (process.env.SCREENSHOT) {
      await page.waitForFunction(() => !flight);
      await page.locator("#title").blur();
      await page.screenshot({ path: process.env.SCREENSHOT });
    }
    await click("activity");
    await page.fill("#instructions", "Connect the campus");
    await page.fill('[name="title"]', "Reach PC1");
    await page.fill('[name="to"]', "10.0.1.2");
    await click("attach");
    await page.waitForFunction(() => view.activity?.objectives.length === 1);
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    const dl = page.waitForEvent("download");
    await click("save");
    const path = await (await dl).path();
    const bytes = fs.readFileSync(path);
    const doc = JSON.parse(bytes);
    assert.equal(doc.links[0].b.port, "FastEthernet0/2");
    const binaryDownload = page.waitForEvent("download");
    await click("binary");
    const binary = fs.readFileSync(await (await binaryDownload).path());
    const tmp = fs.mkdtempSync(
      require("node:path").join(require("node:os").tmpdir(), "sund-"),
    );
    try {
      fs.writeFileSync(tmp + "/lab.sund", bytes);
      execFileSync("cargo", [
        "run",
        "-q",
        "-p",
        "sund-cli",
        "--",
        "convert",
        tmp + "/lab.sund",
        tmp + "/lab.sbf",
      ]);
      assert.deepEqual(fs.readFileSync(tmp + "/lab.sbf"), binary);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
    assert.equal(binary.subarray(0, 3).toString(), "SND");
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", {
      name: "lab.sbf",
      mimeType: "application/octet-stream",
      buffer: binary,
    });
    await page.waitForFunction(() => view.activity?.best === 10);
    assert.deepEqual(
      await page.evaluate(() => JSON.parse(localStorage.getItem("sund-v1"))),
      doc,
    );
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", {
      name: "test.sund",
      mimeType: "application/json",
      buffer: bytes,
    });
    await page.waitForFunction(() => view.nodes.length === 4);
    assert.deepEqual(
      await page.evaluate(() =>
        Object.fromEntries(view.nodes.map((n) => [n.name, n.pos])),
      ),
      doc.positions,
    );
    await device(0);
    await command("ping 10.0.1.2");
    assert.match(await page.innerText("#output"), /Received = 4/);
    await page.fill("#target", "10.0.1.2");
    await click("assess");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /100% success/);
    await clickDialog();
    await page.fill("#target", "10.0.1.2");
    await click("queue");
    await page.waitForFunction(() => view.pending > 0);
    const before = await page.evaluate(() => view.processed);
    await click("step");
    await page.waitForFunction((n) => view.processed === n + 1, before);
    await click("play");
    await page.waitForFunction((n) => view.processed > n + 1, before);
    await click("play");
    for (const ext of ["pkt", "pka"]) {
      const bytes = execFileSync("cargo", [
        "run",
        "-q",
        "-p",
        "sund-app",
        "--example",
        "import_fixture",
        "--",
        ext,
      ]);
      await page.setInputFiles("#file", {
        name: "training." + ext,
        mimeType: "application/octet-stream",
        buffer: bytes,
      });
      await page.waitForSelector("dialog[open]");
      assert.match(await page.innerText("dialog[open]"), /Topology only/);
      assert.equal(await page.evaluate(() => view.nodes[0].name), "TrainingPC");
      await clickDialog();
    }
    await device(0);
    await click("duplicate");
    await page.waitForFunction(() => view.nodes.length === 2);
    await click("undo");
    await page.waitForFunction(() => view.nodes.length === 1);
    await click("redo");
    await page.waitForFunction(() => view.nodes.length === 2);
    await page.reload();
    await page.waitForFunction(() => view.nodes.length === 2);
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await click("triangle");
    await page.waitForFunction(() => view.nodes.length === 5);
    await device(0);
    for (const c of ["enable", "conf t", "spanning-tree priority 4096", "end"])
      await command(c);
    await click("skip");
    await page.waitForFunction(
      () =>
        view.nodes[2].ports[0].tree.includes("Alternate") &&
        view.nodes[2].ports[1].tree.includes("Forwarding"),
    );
    const reference = JSON.parse(
      execFileSync("cargo", [
        "run",
        "-q",
        "-p",
        "sund-app",
        "--example",
        "trace",
        "--",
        "triangle",
      ]),
    );
    const actual = await page.evaluate(() => ({
      processed: view.processed,
      nodes: view.nodes,
      links: view.links,
      events,
    }));
    for (const key of Object.keys(actual))
      assert.deepEqual(actual[key], reference[key], "triangle " + key);
    await device(2);
    await command("show spanning-tree");
    assert.match(await page.innerText("#output"), /Alternate  Blocking/);
    await click("events");
    await page.selectOption("#filter", { label: "STP" });
    await page.waitForSelector(".row");
    assert.match(await page.innerText("#trace"), /STP BPDU/);
    if (process.env.TREE_SCREENSHOT)
      await page.screenshot({ path: process.env.TREE_SCREENSHOT });
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await click("guards");
    await page.waitForFunction(() => view.title === "Protect the campus root");
    for (const [index, port, policy] of [[0, 1, "guard root"], [1, 3, "portfast"]]) {
      await device(index);
      for (const c of ["enable", "conf t", "int fa0/" + port, "spanning-tree " + policy, "end"])
        await command(c);
    }
    await click("skip");
    await page.waitForFunction(() => view.nodes[0].ports[0].tree.includes("root-inconsistent"));
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await click("guardedLab");
    await page.waitForFunction(() => view.title === "Guarded classroom");
    await device(1);
    for (const c of [
      "enable", "conf t", "lldp run", "ip dhcp snooping", "ip dhcp snooping vlan 1",
      "ip arp inspection vlan 1", "int gi0/1", "ip dhcp snooping trust",
      "ip arp inspection trust", "exit", "int fa0/1", "switchport port-security",
      "ip verify source", "ipv6 nd raguard", "end",
    ]) await command(c);
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await click("routedLab");
    await page.waitForFunction(() => view.title === "Routed campus uplinks");
    for (const i of [0, 1]) {
      await device(i);
      for (const c of [
        "enable", "conf t", "int fa0/1", "no switchport",
        "channel-group 1 mode active", "exit", "int fa0/2", "no switchport",
        "channel-group 1 mode active", "exit", "int po1",
        `ip address 10.12.0.${i + 1} 255.255.255.252`,
        `ipv6 address 2001:db8:12::${i + 1}/64`, "end",
      ]) await command(c);
    }
    await click("skip");
    await page.waitForFunction(() => view.nodes[0].ports[0].tree.includes("Routed Po1"));
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await click("add-hub");
    await page.locator("#canvas").click({ position: { x: 320, y: 300 } });
    await page.waitForFunction(() => view.nodes[0]?.kind === "hub");
    await device(0);
    assert.equal(await page.locator("#line").isDisabled(), true);
    assert.equal(await page.evaluate(() => view.nodes[0].ports.length), 8);
    await page.setInputFiles("#file", "labs/hub.sund");
    await page.waitForFunction(() => view.title === "Shared Ethernet");
    await device(1);
    await command("ping 192.0.2.2");
    assert.match(await page.innerText("#output"), /Lost = 0 \(0% loss\)/);
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await click("trunkLab");
    await page.waitForFunction(() => view.title === "Negotiated uplink");
    await device(1);
    for (const c of [
      "enable", "conf t", "int fa0/1", "switchport mode dynamic desirable",
      "exit", "int fa0/3", "switchport access vlan 25", "end",
    ]) await command(c);
    await click("skip");
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", "labs/vtp-auth.sund");
    await page.waitForFunction(() => view.title === "VTP authentication fault");
    await click("skip");
    await device(1);
    for (const c of [
      "enable", "show vtp status", "conf t", "vtp password coral",
      "ip igmp snooping", "ip igmp snooping querier address 192.0.2.5",
      "end", "show ip igmp snooping groups",
    ]) await command(c);
    assert.match(await page.innerText("#output"), /Querier address 192\.0\.2\.5/);
    await click("skip");
    for (const c of ["conf t", "int fa0/3", "switchport access vlan 25", "end"])
      await command(c);
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await click("mst");
    await page.waitForFunction(() => view.title === "Regional load sharing");
    for (const i of [1, 2]) {
      await device(i);
      for (const c of ["enable", "conf t", "spanning-tree mst " + i + " priority 4096", "end"])
        await command(c);
    }
    await click("skip");
    await page.waitForFunction(() => view.nodes[1].ports[0].tree.includes("MST1"));
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await click("access");
    await page.waitForFunction(() => view.title === "Research network");
    await device(3);
    for (const c of [
      "enable",
      "conf t",
      "access-list 101 deny icmp host 10.1.0.10 host 10.2.0.10 echo",
      "access-list 101 permit ip any any",
      "int gi0/0",
      "ip access-group 101 in",
      "end",
    ])
      await command(c);
    await page.waitForFunction(() =>
      view.nodes[3].ports[0].acl?.includes("101 in"),
    );
    await device(0);
    await command("ping 10.2.0.10");
    assert.match(await page.innerText("#output"), /Received = 0/);
    await device(3);
    await command("show access-lists");
    assert.match(await page.innerText("#output"), /echo \(4 matches\)/);
    await click("events");
    await page.selectOption("#filter", { label: "ACL" });
    await page.waitForSelector(".row");
    assert.match(await page.innerText("#trace"), /ACL 101 in 10 deny/);
    if (process.env.ACL_SCREENSHOT)
      await page.screenshot({ path: process.env.ACL_SCREENSHOT });
    await click("activity");
    assert.equal(await page.inputValue('[name="list"]'), "101");
    assert.equal(await page.inputValue('[name="source"]'), "R0");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(
      await page.innerText("dialog[open]"),
      /explicitly denied 4\/4/,
    );
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    const saveLab = page.waitForEvent("download");
    await click("binary");
    const rawLab = fs.readFileSync(await (await saveLab).path());
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", {
      name: "graded.sbf",
      mimeType: "application/octet-stream",
      buffer: rawLab,
    });
    await page.waitForFunction(
      () =>
        view.activity?.best === 10 &&
        view.nodes[3].ports[0].acl?.includes("101 in"),
    );
    await device(1);
    await command("ping 10.2.0.10");
    assert.match(await page.innerText("#output"), /Received = 4/);
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", "labs/bundle.sund");
    await page.waitForFunction(() => view.nodes.length === 4);
    await device(0);
    for (const c of [
      "enable",
      "conf t",
      "int fa0/1",
      "channel-group 1 mode active",
      "exit",
      "int fa0/2",
      "channel-group 1 mode act",
      "end",
    ])
      await command(c);
    await click("skip");
    await page.waitForFunction(() =>
      view.nodes[0].ports
        .slice(0, 2)
        .every((p) => p.tree?.includes("Po1") && p.tree.includes("Forwarding")),
    );
    await command("show etherchannel summary");
    assert.match(
      await page.innerText("#output"),
      /FastEthernet0.2 active bundled/,
    );
    for (const c of [
      "conf t",
      "interface port-channel 1",
      "port-channel min-links 2",
      "spanning-tree cost 7",
      "end",
      "show interfaces Po1",
    ])
      await command(c);
    assert.match(
      await page.innerText("#output"),
      /Port-channel1 is up, 2\/2 bundled/,
    );
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await device(2);
    await command("ping 192.0.2.2");
    assert.match(await page.innerText("#output"), /Received = 4/);
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", "labs/pagp.sund");
    await page.waitForFunction(() => view.nodes.length === 4);
    await device(0);
    for (const c of [
      "enable",
      "conf t",
      "int fa0/1",
      "channel-group 1 mode des",
      "exit",
      "int fa0/2",
      "channel-group 1 mode desirable",
      "end",
    ])
      await command(c);
    await click("skip");
    await command("show etherchannel summary");
    assert.match(
      await page.innerText("#output"),
      /PAgP FastEthernet0.2 desirable bundled/,
    );
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", "labs/rip.sund");
    await page.waitForFunction(() => view.nodes.length === 5);
    for (const i of [0, 1, 2]) {
      await device(i);
      for (const c of [
        "enable",
        "conf t",
        "router rip",
        "version 2",
        "network 192.0.2.0",
        "network 10.0.0.0",
        "end",
      ])
        await command(c);
    }
    await click("skip");
    await device(0);
    await command("show ip route");
    assert.match(await page.innerText("#output"), /120\/2.*192\.0\.2\.2/);
    await device(3);
    await command("ping 10.2.0.10");
    assert.match(await page.innerText("#output"), /Received = 4/);
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", "labs/svi.sund");
    await page.waitForFunction(() => view.nodes.length === 3);
    await device(0);
    for (const c of [
      "enable",
      "conf t",
      "ip routing",
      "int vlan 10",
      "ip address 10.1.0.1 255.255.255.0",
      "no shut",
      "exit",
      "int vlan 20",
      "ip address 10.2.0.1 255.255.255.0",
      "no shutdown",
      "end",
      "show ip route",
    ])
      await command(c);
    assert.match(await page.innerText("#output"), /10\.2\.0\.0.*Vlan20/);
    await device(1);
    await command("ping 10.2.0.10");
    assert.match(await page.innerText("#output"), /Received = 4/);
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", "labs/ipv6.sund");
    await page.waitForFunction(() => view.nodes.length === 5);
    for (const [i, route] of [
      [2, "ipv6 route 2001:db8:2::/64 2001:db8:12::2"],
      [3, "ipv6 route ::/0 2001:db8:12::1"],
    ]) {
      await device(i);
      for (const c of [
        "enable",
        "conf t",
        "ipv6 unicast-routing",
        route,
        "end",
      ])
        await command(c);
    }
    await device(0);
    await command("ipconfig /auto6");
    const assigned = (await page.innerText("#output")).match(
      /SLAAC assigned (\S+\/64)/,
    );
    assert.ok(assigned);
    for (const address of [assigned[1], "2001:db8:1::1/64"]) {
      await device(2);
      for (const c of [
        "conf t",
        "int gi0/0",
        address === assigned[1]
          ? "ipv6 address " + address
          : "no ipv6 address " + assigned[1],
        "end",
      ])
        await command(c);
      await device(0);
      await command("ipconfig /auto6");
      const result = (await page.innerText("#output"))
        .split("ipconfig /auto6")
        .at(-1);
      assert.match(
        result,
        address === assigned[1] ? /SLAAC duplicate address/ : /SLAAC assigned/,
      );
    }
    await command("tracert 2001:db8:2::10");
    assert.match(
      await page.innerText("#output"),
      /3 2001:db8:2::10 Echo reply/,
    );
    await command("ping 2001:db8:2::10");
    assert.match(await page.innerText("#output"), /ICMPv6.*Received = 4/);
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await command("ping 2001:db8:2::10 size 8192");
    assert.match(
      (await page.innerText("#output")).split("size 8192").at(-1),
      /Echo reply/,
    );
    await device(2);
    for (const c of [
      "conf t",
      "int gi0/0",
      "ipv6 address 2001:db8:3::1/64",
      "ipv6 nd prefix 2001:db8:3::/64 240 120",
      "end",
    ])
      await command(c);
    await device(0);
    await command("ipconfig /auto6");
    await command("show ipv6 interface brief");
    const addresses = (await page.innerText("#output"))
      .split("show ipv6 interface brief")
      .at(-1);
    assert.match(addresses, /2001:db8:1:.*preferred/);
    assert.match(addresses, /2001:db8:3:.*preferred/);
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", "labs/dhcp6.sund");
    await page.waitForFunction(() => view.nodes.length === 5);
    await device(2);
    for (const c of [
      "enable",
      "conf t",
      "ipv6 dhcp pool LAN",
      "address prefix 2001:db8:1::/64",
      "exit",
      "int gi0/0",
      "ipv6 dhcp server LAN",
      "end",
    ])
      await command(c);
    await device(0);
    await click("dhcp6");
    await page.waitForFunction(() =>
      document.querySelector("#output").textContent.includes("DHCPv6 assigned"),
    );
    await click("lease6");
    await page.waitForFunction(() =>
      document.querySelector("#output").textContent.includes("remaining"),
    );
    await device(2);
    await command("show ipv6 dhcp binding");
    assert.match(await page.innerText("#output"), /2001:db8:1::100/);
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", "labs/nat.sund");
    await page.waitForFunction(() => view.nodes.length === 5);
    await device(3);
    for (const c of [
      "enable",
      "conf t",
      "int gi0/0",
      "ip nat inside",
      "exit",
      "int gi0/1",
      "ip nat outside",
      "exit",
      "access-list 1 permit 10.1.0.0 0.0.0.255",
      "ip nat inside source list 1 interface Gi0/1 overload",
      "ip nat inside source static 10.1.0.10 198.51.100.20",
      "end",
    ])
      await command(c);
    await device(1);
    await command("ping 198.51.100.10");
    assert.match(await page.innerText("#output"), /Received = 4/);
    await device(3);
    await command("show ip nat translations");
    assert.match(
      await page.innerText("#output"),
      /ICMP\s+198\.51\.100\.1:\d+\s+10\.1\.0\.20:/,
    );
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    for (const shared of [false, true]) {
      if (shared) {
        await click("fresh");
        await page.waitForFunction(() => !view.nodes.length);
      }
      await page.setInputFiles(
        "#file",
        shared ? "labs/multipoint.sund" : "labs/ospf.sund",
      );
      await page.waitForFunction(
        (count) => view.nodes.length === count,
        shared ? 6 : 5,
      );
      for (const i of [0, 1, 2]) {
        await device(i);
        for (const c of [
          "enable",
          "conf t",
          "router ospf 1",
          "network 0.0.0.0 255.255.255.255 area 0",
          ...(shared
            ? [
                "exit",
                i === 0 ? "int gi0/1" : "int gi0/0",
                "ip ospf network point-to-multipoint",
                "ip ospf hello-interval 2",
                "ip ospf dead-interval 8",
              ]
            : []),
          "end",
        ])
          await command(c);
      }
      await click("skip");
      await device(1);
      await command("show ip ospf neighbor detail");
      const adjacencies = await page.innerText("#output");
      assert.equal(adjacencies.match(/Full/g)?.length, 2);
      assert.equal(
        adjacencies.match(/Request list 0  Retransmission queue 0/g)?.length,
        2,
      );
      await device(0);
      await command("show ip route");
      assert.match(
        await page.innerText("#output"),
        shared ? /110\/2.*192\.0\.2\.3/ : /110\/3.*192\.0\.2\.2/,
      );
      await device(3);
      await command("ping 10.2.0.10");
      assert.match(await page.innerText("#output"), /Received = 4/);
      await click("activity");
      await click("grade");
      await page.waitForSelector("dialog[open]");
      assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
      await clickDialog();
    }
    await click("fresh");
    await page.waitForFunction(() => !view.nodes.length);
    await page.setInputFiles("#file", "labs/broadcast.sund");
    await page.waitForFunction(() => view.nodes.length === 7);
    for (const i of [0, 1, 2, 6]) {
      await device(i);
      for (const c of [
        "enable",
        "conf t",
        "router ospf 1",
        "network 0.0.0.0 255.255.255.255 area 0",
        "exit",
        i === 0 ? "int gi0/1" : "int gi0/0",
        "ip ospf network broadcast",
        "ip ospf priority " + (i === 1 ? 100 : i === 6 ? 50 : 0),
        "ip ospf hello-interval 2",
        "ip ospf dead-interval 8",
        "end",
      ])
        await command(c);
    }
    await click("skip");
    await device(0);
    await command("show ip ospf");
    assert.match(
      await page.innerText("#output"),
      /DR 192\.0\.2\.2 BDR 192\.0\.2\.4/,
    );
    await command("show ip ospf database");
    assert.match(await page.innerText("#output"), /Network-LSA 192\.0\.2\.2/);
    await click("activity");
    await click("grade");
    await page.waitForSelector("dialog[open]");
    assert.match(await page.innerText("dialog[open]"), /Score 10\/10/);
    await clickDialog();
    for (const c of ["conf t", "int gi0/0", "ip ospf cost 12", "end"])
      await command(c);
    await click("skip");
    await device(2);
    await command("show ip route");
    assert.match(
      await page.innerText("#output"),
      /10\.1\.0\.0\/24 \[110\/13\] via 192\.0\.2\.1/,
    );
    assert.deepEqual(errors, []);
    console.log(
      "Native/WASM parity, routed ping, assessment and file round trip passed",
    );
  } catch (e) {
    console.error(await page.innerText("body"), errors);
    throw e;
  } finally {
    await browser.close();
  }
})();
