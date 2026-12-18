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
  const clickDialog = () => page.click("dialog button");
  const device = (i) => page.click('[data-i="' + i + '"]');
  const command = async (line) => {
    await page.fill("#line", line);
    await page.press("#line", "Enter");
    await page.waitForFunction(
      (line) => document.querySelector("#output").textContent.includes(line),
      line,
    );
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
    const dl = page.waitForEvent("download");
    await click("save");
    const path = await (await dl).path();
    const bytes = fs.readFileSync(path);
    const doc = JSON.parse(bytes);
    assert.equal(doc.links[0].b.port, "FastEthernet0/2");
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
    assert.match(await page.innerText("dialog"), /100% success/);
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
      assert.match(await page.innerText("dialog"), /Topology only/);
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
