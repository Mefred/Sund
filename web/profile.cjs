// Opt-in local measurement. Wall times are reported, never used as pass criteria.
const { chromium } = require("playwright");
(async () => {
  const browser = await chromium.launch();
  try {
    const p = await browser.newPage({ viewport: { width: 1440, height: 900 } });
    await p.goto(process.env.SUND_URL || "http://localhost:8172");
    await p.waitForFunction(() => view.nodes.length === 3);
    console.log(
      await p.evaluate(async () => {
        const measure = async (request) => {
          const start = performance.now();
          const done = new Promise((resolve) =>
            worker.addEventListener("message", resolve, { once: true }),
          );
          worker.postMessage(request);
          await done;
          return performance.now() - start;
        };
        const times = [];
        for (let i = 0; i < 12; i++)
          times.push(
            await measure({
              op: "terminal",
              name: "PC0",
              line: "ping 192.168.1.2",
            }),
          );
        const data = JSON.parse(localStorage.getItem("sund-v1"));
        for (let i = 0; i < 197; i++)
          data.nodes.push({ name: "Lab" + i, kind: "pc" });
        const load = await measure({
          op: "open",
          filename: "200.sund",
          file: local(JSON.stringify(data)),
        });
        const start = performance.now();
        for (let i = 0; i < 100; i++) {
          x++;
          transform();
        }
        const pan = (performance.now() - start) / 100;
        const frames = [];
        for (let i = 0; i < 30; i++) {
          x++;
          transform();
          frames.push(await new Promise(requestAnimationFrame));
        }
        return {
          pingMsMedian: times.sort((a, b) => a - b)[6],
          load200Ms: load,
          panJSms: pan,
          frameMs: (frames.at(-1) - frames[0]) / 29,
        };
      }),
    );
  } finally {
    await browser.close();
  }
})();
