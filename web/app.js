"use strict";
const $ = (id) => document.getElementById(id),
  on = (id, f) => ($(id).onclick = f);
const esc = (s) =>
  String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
const worker = new Worker(globalThis.sundWorker || "worker.js");
const send = (op, args = {}) =>
  worker.postMessage({ op, ...args }, args.file ? [args.file] : []);
const warn = (s) => {
  document.querySelector("dialog pre").textContent = s;
  document.querySelector("dialog").showModal();
};
let view = { nodes: [], links: [] },
  nodes = new Map(),
  selected = [],
  tool = "select",
  first,
  drag;
let scale = 1,
  x = 0,
  y = 0,
  mapTransform,
  events = [],
  cursor = 0,
  playing = false,
  next = 0,
  flight,
  waiting = false;
let active,
  historyLines = [],
  index = 0,
  tab = "terminal",
  saved,
  dirty = false;
const current = () => nodes.get(selected[0]);
const local = (text) => new TextEncoder().encode(text).buffer;
const open = (filename, file) => send("open", { filename, file });
const confirmChange = () =>
  !dirty ||
  confirm("Replace the current lab? Download a copy first to keep it.");
try {
  saved = localStorage.getItem("sund-v1");
} catch {}
send("catalog");
if (saved) open("session.sund", local(saved));
else send("init");
worker.onerror = (e) => warn(e.message);
worker.onmessage = ({ data: r }) => {
  const { request: q } = r;
  if (r.profiles) {
    for (const p of r.profiles) {
      const info = [
        p.fast && p.fast + " FE",
        p.gig && p.gig + " GE",
        p.serial && p.serial + " serial*",
      ]
        .filter(Boolean)
        .join(" / ");
      models.push([
        { pc: "Endpoints", switch: "Switches", hub: "Repeaters", router: "Routers" }[p.kind],
        p.key,
        p.name,
        info,
      ]);
    }
    library();
    return;
  }
  if (q.op === "step") waiting = false;
  if (r.terminal && !r.view) {
    if (active === q.name) updateTerminal(r.terminal);
    return;
  }
  if (r.error) {
    warn(r.error);
    if (!view.title) send("init");
    return;
  }
  if (r.file) {
    const a = document.createElement("a");
    const binary = q.op === "binary";
    a.download = view.title + (binary ? ".sbf" : ".sund");
    a.href = URL.createObjectURL(
      new Blob([r.file], {
        type: binary ? "application/octet-stream" : "application/json",
      }),
    );
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 3000);
    dirty = false;
    return;
  }
  if (q.op === "activity") $("activityDialog").close();
  view = r.view;
  $("activity").textContent = view.activity
    ? "Activity · " + view.activity.best + " pts"
    : "Activity";
  nodes = new Map(view.nodes.map((n) => [n.name, n]));
  if (r.reset) {
    events = [];
    cursor = 0;
    flight = null;
    stop();
    $("dots").replaceChildren();
  }
  if (q.op === "skip") {
    cursor = events.length + view.events.length;
    flight = null;
    $("dots").replaceChildren();
  }
  if (
    q.op === "step" &&
    view.events.some((e) => e.text.startsWith("STP ") && e.kind === "INFO")
  ) {
    render();
    if (current()?.kind === "switch") inspect();
  }
  if (q.op === "queue") {
    cursor = events.length + view.events.length;
    stop();
    panel("events");
    $("filter").selectedIndex = 0;
  }
  events.push(...view.events);
  if (events.length > 1200) {
    cursor = Math.max(0, cursor - events.length + 1200);
    events = events.slice(-1200);
  }
  const loading = [
    "init",
    "new",
    "open",
    "demo",
    "triangle",
    "guardedLab",
    "routedLab",
    "trunkLab",
    "guards",
    "mst",
    "access",
    "relay",
  ].includes(q.op);
  if (loading) {
    panel("terminal");
    selected = [];
    setTool("select");
    dirty = false;
  } else if (
    !["tab", "step", "skip", "reset", "queue", "assess"].includes(q.op) &&
    (q.op !== "terminal" || q.line)
  )
    dirty = true;
  let storage = true;
  if (r.doc)
    try {
      localStorage.setItem("sund-v1", r.doc);
    } catch {
      storage = false;
    }
  if (r.selection?.length) selected = r.selection;
  selected = selected.filter((k) => nodes.has(k));
  if (r.terminal && active === q.name) {
    updateTerminal(r.terminal);
  }
  if (!["tab", "step", "queue", "assess"].includes(q.op)) {
    $("title").value = view.title;
    $("undo").disabled = !view.undo;
    $("redo").disabled = !view.redo;
    if (loading) fit();
    if (
      r.reset &&
      [
        "undo",
        "redo",
        "open",
        "reset",
        "new",
        "triangle",
        "guardedLab",
        "routedLab",
        "trunkLab",
        "guards",
        "mst",
        "access",
        "relay",
        "demo",
      ].includes(q.op)
    )
      active = null;
    render();
    inspect();
    session();
  }
  $("clock").textContent =
    view.time +
    "  ·  " +
    view.processed +
    " events  ·  " +
    view.pending +
    " queued";
  $("status").textContent =
    (storage ? "●  Local  /  " : "Storage unavailable · download to save / ") +
    view.nodes.length +
    " devices  /  " +
    view.links.length +
    " links";
  trace();
  if (q.op === "step" && !playing && events.length > cursor) {
    one();
    animate();
  }
  if (r.message) warn(r.message);
};
on("fresh", () => {
  if (confirmChange()) send("new");
});
on("open", () => $("file").click());
$("file").onchange = async (e) => {
  const f = e.target.files[0];
  if (f && confirmChange()) open(f.name, await f.arrayBuffer());
  e.target.value = "";
};
on("save", () => send("save"));
on("binary", () => send("binary"));
$("title").onchange = (e) =>
  send("rename", { title: e.target.value || "Untitled lab" });
for (const id of ["undo", "redo", "reset"]) on(id, () => send(id));
for (const [id, panel] of [
  ["library", "left"],
  ["inspect", "right"],
])
  on(id, () => ($(panel).hidden = !$(panel).hidden));
if (innerWidth < 950) $("right").hidden = $("left").hidden = true;
for (const el of document.querySelectorAll(".grip"))
  el.onpointerdown = (e) => {
    const k = el.parentNode.id,
      v = k === "left" ? "--l" : k === "right" ? "--r" : "--h";
    el.setPointerCapture(e.pointerId);
    el.onpointermove = (e) =>
      document.body.style.setProperty(
        v,
        Math.min(
          540,
          Math.max(
            155,
            k === "left"
              ? e.clientX
              : k === "right"
                ? innerWidth - e.clientX
                : innerHeight - e.clientY - 28,
          ),
        ) + "px",
      );
    el.onlostpointercapture = () => (el.onpointermove = null);
  };
const models = [];
const icon = (k) => '<svg class="' + k + '"><use href="#' + k + '"/></svg>';
function library() {
  let last = "";
  $("models").replaceChildren();
  for (const [cat, id, name, info] of models) {
    if (
      !(cat + name + info)
        .toLowerCase()
        .includes($("search").value.toLowerCase())
    )
      continue;
    if (cat !== last)
      $("models").insertAdjacentHTML("beforeend", "<h4>" + cat + "</h4>");
    last = cat;
    const b = document.createElement("button");
    b.id = "add-" + id;
    b.className = "model";
    b.draggable = true;
    b.title = "Drag to canvas or click then place. Ethernet connections only.";
    b.innerHTML =
      icon(
        cat === "Repeaters" ? "hub" : cat === "Endpoints" ? "pc" : cat === "Switches" ? "switch" : "router",
      ) +
      "<span>" +
      name +
      "<small>" +
      info +
      "</small></span>";
    b.onclick = () => {
      setTool(id);
      if (innerWidth < 950) $("left").hidden = true;
    };
    b.ondragstart = (e) => e.dataTransfer.setData("text/plain", id);
    $("models").append(b);
  }
}
library();
$("search").oninput = library;
function setTool(t) {
  tool = t;
  first = null;
  $("picker").hidden = true;
  for (const b of document.querySelectorAll(".model,#select,#cable"))
    b.classList.toggle("active", b.id === t || b.id === "add-" + t);
  $("hint").textContent =
    t === "select"
      ? "Drag to pan  ·  Shift to select multiple"
      : t === "cable"
        ? "Choose source device"
        : "Click the grid to place a device";
}
for (const t of ["select", "cable"]) on(t, () => setTool(t));
on("duplicate", () => send("duplicate", { names: selected }));
on("del", () => send("delete", { names: selected }));
document.onkeydown = (e) => {
  if (
    e.target.matches("input,select") ||
    document.querySelector("dialog[open]")
  )
    return;
  if (e.key === "Escape") setTool("select");
  if (e.key === "Delete") $("del").click();
  if (e.ctrlKey || e.metaKey) {
    const b = {
      d: "duplicate",
      s: "save",
      z: e.shiftKey ? "redo" : "undo",
      y: "redo",
    }[e.key.toLowerCase()];
    if (b) {
      e.preventDefault();
      $(b).click();
    }
  }
};
const stage = $("stage"),
  svg = $("canvas");
const screenPoint = (e) => {
  const b = stage.getBoundingClientRect();
  return [e.clientX - b.left, e.clientY - b.top];
};
const world = ([a, b]) => [(a - x) / scale, (b - y) / scale];
const snap = (n) => Math.round(n / 20) * 20;
function bounds() {
  let l = Infinity,
    r = -Infinity,
    t = Infinity,
    b = -Infinity;
  for (const {
    pos: [a, c],
  } of view.nodes) {
    l = Math.min(l, a);
    r = Math.max(r, a);
    t = Math.min(t, c);
    b = Math.max(b, c);
  }
  return view.nodes.length
    ? [l - 90, t - 90, r - l + 180, b - t + 180]
    : [-200, -150, 400, 300];
}
function fit() {
  const [a, b, w, h] = bounds();
  scale = Math.min(1.35, stage.clientWidth / w, stage.clientHeight / h) || 1;
  x = stage.clientWidth / 2 - (a + w / 2) * scale;
  y = stage.clientHeight / 2 - (b + h / 2) * scale;
  transform();
}
function transform() {
  $("world").setAttribute(
    "transform",
    "translate(" + x + " " + y + ") scale(" + scale + ")",
  );
  stage.style.backgroundPosition =
    x - 10 * scale + "px " + (y - 10 * scale) + "px";
  stage.style.backgroundSize = 20 * scale + "px " + 20 * scale + "px";
  $("fit").textContent = Math.round(scale * 100) + "%";
  const [a, b, w, h] = bounds(),
    s = Math.min(300 / w, 168 / h),
    mx = 150 - (a + w / 2) * s,
    my = 84 - (b + h / 2) * s;
  mapTransform = { mx, my, s };
  const c = $("map").getContext("2d");
  c.resetTransform();
  c.clearRect(0, 0, 300, 168);
  c.setTransform(s, 0, 0, s, mx, my);
  c.lineWidth = 2 / s;
  c.strokeStyle = "#58819c";
  for (const l of view.links) {
    c.beginPath();
    c.moveTo(...nodes.get(l.a.node).pos);
    c.lineTo(...nodes.get(l.b.node).pos);
    c.stroke();
  }
  c.fillStyle = "#69dece";
  for (const {
    pos: [u, v],
  } of view.nodes)
    c.fillRect(u - 5 / s, v - 5 / s, 10 / s, 10 / s);
  c.strokeStyle = "#aacdea";
  c.strokeRect(
    -x / scale,
    -y / scale,
    stage.clientWidth / scale,
    stage.clientHeight / scale,
  );
}
new ResizeObserver(transform).observe(stage);
$("map").onclick = (e) => {
  const { mx, my, s } = mapTransform;
  x =
    stage.clientWidth / 2 -
    (((e.offsetX * 300) / e.target.clientWidth - mx) / s) * scale;
  y =
    stage.clientHeight / 2 -
    (((e.offsetY * 168) / e.target.clientHeight - my) / s) * scale;
  transform();
};
function zoom(f, [u, v] = [stage.clientWidth / 2, stage.clientHeight / 2]) {
  const [a, b] = world([u, v]);
  scale = Math.max(0.08, Math.min(4, scale * f));
  x = u - a * scale;
  y = v - b * scale;
  transform();
}
on("fit", fit);
on("minus", () => zoom(0.8));
on("plus", () => zoom(1.25));
svg.onwheel = (e) => {
  e.preventDefault();
  zoom(Math.exp(-e.deltaY * 0.001), screenPoint(e));
};
const short = (s) =>
  s.replace("FastEthernet", "Fa").replace("GigabitEthernet", "Gi");
function edges() {
  $("edges").innerHTML = view.links
    .map(({ a, b, speed }, i) => {
      const [u, v] = nodes.get(a.node).pos,
        [m, n] = nodes.get(b.node).pos;
      const dist = Math.hypot(m - u, n - v) || 1,
        dx = (m - u) / dist,
        dy = (n - v) / dist;
      const mark = (p, x, y, d) =>
        '<circle cx="' +
        (x + d * dx * 40) +
        '" cy="' +
        (y + d * dy * 40) +
        '" r="4" fill="' +
        (!a.up || !b.up ? "#ff766c" : p.blocked ? "#ffc458" : "#55e4b6") +
        '"/><text x="' +
        (x + d * dx * 61 + dy * 17) +
        '" y="' +
        (y + d * dy * 61 - dx * 11) +
        '">' +
        esc(short(p.port)) +
        "</text>";
      return (
        '<g data-link="' +
        i +
        '"><title>' +
        speed +
        ' Mb/s · Click to inspect</title><path d="M' +
        u +
        " " +
        v +
        " L" +
        m +
        " " +
        n +
        '" stroke="#59859b" stroke-width="2"/><path d="M' +
        u +
        " " +
        v +
        " L" +
        m +
        " " +
        n +
        '" stroke="transparent" stroke-width="14"/>' +
        mark(a, u, v, 1) +
        mark(b, m, n, -1) +
        "</g>"
      );
    })
    .join("");
}
function render() {
  $("del").disabled = $("duplicate").disabled = !selected.length;
  $("devices").innerHTML = view.nodes
    .map(
      ({ name, kind, pos }, i) =>
        '<g data-i="' +
        i +
        '" transform="translate(' +
        pos +
        ')" class="' +
        esc(kind) +
        (selected.includes(name) ? " selected" : "") +
        '"><title>' +
        esc(name) +
        (kind === "hub" ? " · Unmanaged repeater" : " · Double click for terminal") + '</title><rect x="-44" y="-36" width="88" height="90" rx="10"/><use x="-32" y="-27" width="64" height="54" href="#' +
        esc(kind) +
        '"/><text y="43">' +
        esc(name) +
        "</text></g>",
    )
    .join("");
  edges();
  transform();
}
function place(model, p) {
  const [x, y] = world(p).map(snap);
  send("add", { model, x, y });
  setTool("select");
}
svg.ondragover = (e) => e.preventDefault();
svg.ondrop = (e) => {
  e.preventDefault();
  place(e.dataTransfer.getData("text/plain"), screenPoint(e));
};
function wire(n, p) {
  const pick = (port) => {
    $("picker").hidden = true;
    const ep = { node: n.name, port };
    if (!first) {
      first = ep;
      $("hint").textContent = "From " + n.name + " · choose destination";
    } else {
      send("connect", { a: first, b: ep, mbps: +$("wire").value || null });
      setTool("select");
    }
  };
  if ($("auto").checked) return pick("");
  const menu = $("picker");
  menu.hidden = false;
  menu.replaceChildren();
  menu.style.left = Math.max(0, Math.min(stage.clientWidth - 205, p[0])) + "px";
  menu.style.top =
    Math.max(0, Math.min(stage.clientHeight * 0.35, p[1])) + "px";
  for (const port of n.ports) {
    const b = document.createElement("button");
    const serial = port.name.startsWith("Serial");
    b.textContent =
      port.name + (port.busy ? " · in use" : serial ? " · unsupported" : "");
    b.disabled = port.busy || serial;
    b.onclick = () => pick(port.name);
    menu.append(b);
  }
}
svg.onpointerdown = (e) => {
  const p = screenPoint(e),
    n = view.nodes[e.target.closest("[data-i]")?.dataset.i],
    link = e.target.closest("[data-link]");
  $("picker").hidden = true;
  if (tool === "cable") {
    if (n) wire(n, p);
    return;
  }
  if (tool !== "select") return place(tool, p);
  if (link) {
    showLink(+link.dataset.link);
    return;
  }
  svg.setPointerCapture(e.pointerId);
  if (n) {
    if (e.shiftKey)
      selected = selected.includes(n.name)
        ? selected.filter((k) => k !== n.name)
        : [...selected, n.name];
    else if (!selected.includes(n.name)) selected = [n.name];
    drag = { p, items: selected.map((k) => [nodes.get(k), nodes.get(k).pos]) };
  } else {
    drag = { p, x, y, box: e.shiftKey };
    selected = [];
  }
  render();
  inspect();
  session();
};
svg.onpointermove = (e) => {
  if (!drag) return;
  const [u, v] = screenPoint(e),
    dx = u - drag.p[0],
    dy = v - drag.p[1];
  if (drag.items) {
    if (!drag.moved && Math.hypot(dx, dy) < 4) return;
    drag.moved = true;
    for (const [n, [a, b]] of drag.items)
      n.pos = [snap(a + dx / scale), snap(b + dy / scale)];
    for (const el of $("devices").querySelectorAll(".selected"))
      el.setAttribute(
        "transform",
        "translate(" + view.nodes[el.dataset.i].pos + ")",
      );
    edges();
    transform();
  } else if (drag.box) {
    const a = Math.min(u, drag.p[0]),
      b = Math.min(v, drag.p[1]);
    for (const [k, value] of Object.entries({
      x: a,
      y: b,
      width: Math.abs(dx),
      height: Math.abs(dy),
      visibility: "visible",
    }))
      $("box").setAttribute(k, value);
    selected = view.nodes
      .filter(
        ({ pos: [m, n] }) =>
          m * scale + x >= a &&
          m * scale + x <= a + Math.abs(dx) &&
          n * scale + y >= b &&
          n * scale + y <= b + Math.abs(dy),
      )
      .map((n) => n.name);
    render();
  } else {
    x = drag.x + dx;
    y = drag.y + dy;
    transform();
  }
};
svg.onpointerup = svg.onpointercancel = () => {
  if (drag?.moved)
    send("move", {
      positions: Object.fromEntries(drag.items.map(([n]) => [n.name, n.pos])),
    });
  if (drag?.box) {
    inspect();
    session();
  }
  drag = null;
  $("box").setAttribute("visibility", "hidden");
};
svg.ondblclick = () => {
  if (current()) focusShell();
};
function showLink(i) {
  const { a, b, speed } = view.links[i];
  $("right").hidden = false;
  $("details").innerHTML =
    "<h3>Ethernet · " +
    speed +
    " Mb/s</h3>" +
    [a, b]
      .map((p) => "<p>" + esc(p.node) + " · " + esc(p.port) + "</p>")
      .join("") +
    '<button id="disconnect">Remove cable</button>';
  on("disconnect", () => send("disconnect", { index: i }));
}
function inspect() {
  const n = current(),
    el = $("details");
  if (!n) {
    el.innerHTML =
      "<h3>Topology</h3><p>Select a device to configure its interfaces or open a terminal.</p><h4>Devices</h4>" +
      view.nodes
        .map(
          (n) =>
            '<button class="model">' + icon(n.kind) + esc(n.name) + "</button>",
        )
        .join("") +
      '<h4>Workspace</h4><button id="demo">Load example lab</button><button id="triangle">STP · Redundant campus</button><button id="guards">STP · Protect the root</button><button id="guardedLab">Security · Guarded classroom</button><button id="routedLab">LACP · Routed uplinks</button><button id="trunkLab">DTP · Negotiated uplink</button><button id="mst">MST · Regional load sharing</button><button id="access">ACL · Research network</button><button id="relay">DHCP · Remote classroom</button>';
    el.querySelectorAll("button.model").forEach(
      (b, i) =>
        (b.onclick = () => {
          selected = [view.nodes[i].name];
          render();
          inspect();
          session();
        }),
    );
    if (view.activity) {
      const hint = document.createElement("p");
      hint.textContent = view.activity.instructions;
      el.prepend(hint);
    }
    on("relay", () => {
      if (confirmChange()) send("relay");
    });
    on("access", () => {
      if (confirmChange()) send("access");
    });
    on("guardedLab", () => { if (confirmChange()) send("guardedLab"); });
    on("routedLab", () => { if (confirmChange()) send("routedLab"); });
    on("trunkLab", () => { if (confirmChange()) send("trunkLab"); });
    on("mst", () => { if (confirmChange()) send("mst"); });
    on("guards", () => { if (confirmChange()) send("guards"); });
    on("triangle", () => {
      if (confirmChange()) send("triangle");
    });
    on("demo", () => {
      if (confirmChange()) send("demo");
    });
    return;
  }
  const p = n.ports[0] || {};
  el.innerHTML =
    '<h3>Inspector</h3><div class="model">' +
    icon(n.kind) +
    "<span>" +
    esc(n.name) +
    "<small>" +
    esc(n.model || n.kind) +
    " · " +
    selected.length +
    ' selected</small></span></div>' +
    (n.kind === "hub" ? "<small>Unmanaged · shared 100 Mb/s half-duplex</small>" :
      '<button id="console" class="active">Open terminal ↘</button>') +
    (n.kind === "pc"
      ? "<h4>IP configuration</h4>" +
        [
          ["addr", "IPv4 address", p.ip],
          ["mask", "Subnet mask", p.mask || "255.255.255.0"],
          ["gateway", "Default gateway", n.gateway],
          ["dns", "DNS server", n.dns],
        ]
          .map(
            ([id, l, v]) =>
              "<label>" +
              l +
              '<input id="' +
              id +
              '" value="' +
              esc(v) +
              '"></label>',
          )
          .join("") +
        '<button id="apply" class="primary">Apply</button><button id="dhcp">DHCP</button><h4>IPv6 addressing</h4><button id="auto6">SLAAC</button><button id="dhcp6">DHCPv6</button><button id="lease6">Lease details</button><h4>Diagnostics</h4><input id="target" placeholder="Address or hostname"><button id="ping">Ping</button><button id="lookup">DNS lookup</button><button id="cache">DNS cache</button><button id="flush">Flush DNS</button><button id="queue" title="Schedule a ping for Step or Play">Queue ping</button><button id="assess" title="Evaluate 100% IPv4 reachability">Assess reachability</button>'
      : "<p>Configure with IOS commands in the terminal. Serial cabling is unsupported.</p>") +
    "<h4>Interfaces</h4>" +
    n.ports
      .map(
        (p) =>
          '<div class="port">' +
          esc(p.name) +
          '<span class="spacer"></span><span class="' +
          (p.busy && p.up ? "up" : "down") +
          '">' +
          (!p.busy ? "Free" : p.up ? "Up" : "Down") +
          "</span><small>" +
          p.speed +
          " Mb/s " +
          esc(p.ip) +
          (p.acl ? "<br>" + esc(p.acl) : "") +
          (p.vlan ? "<br>" + esc(p.vlan) : "") +
          (p.tree ? "<br>" + esc(p.tree) : "") +
          (p.security ? "<br>" + esc(p.security) : "") +
          "</small></div>",
      )
      .join("");
  if (n.kind !== "hub") on("console", focusShell);
  if (n.kind === "pc") {
    on("cache", () => run("ipconfig /displaydns"));
    on("flush", () => run("ipconfig /flushdns"));
    on("apply", () => {
      const [a, m, g, d] = ["addr", "mask", "gateway", "dns"].map((k) =>
        $(k).value.trim(),
      );
      if (a) run("ipconfig /ip " + a + " " + m + (g ? " /gw " + g : ""));
      else if (g) run("ipconfig /dg " + g);
      if (d) run("ipconfig /dns " + d);
    });
    on("dhcp", () => run("ipconfig /dhcp"));
    on("dhcp6", () => run("ipconfig /dhcp6"));
    on("auto6", () => run("ipconfig /auto6"));
    on("lease6", () => run("show ipv6 dhcp interface"));
    on("ping", () => run("ping " + $("target").value));
    on("queue", () =>
      send("queue", { name: n.name, target: $("target").value }),
    );
    on("assess", () =>
      send("assess", { name: n.name, target: $("target").value }),
    );
    on("lookup", () => run("nslookup " + $("target").value));
  }
}
function updateTerminal(t) {
  historyLines = t.history;
  index = historyLines.length;
  $("prompt").textContent = t.prompt;
  $("output").textContent = t.output.join("\n");
  $("output").scrollTop = $("output").scrollHeight;
  if (t.completion != null) $("line").value = t.completion;
}
function session() {
  const hub = current()?.kind === "hub";
  const name = hub ? null : current()?.name;
  if (active === name && name) return;
  active = name;
  $("line").value = "";
  $("line").disabled = !active;
  $("prompt").textContent = "";
  $("output").textContent = hub ? "Unmanaged hub · no console" : name ? "" : "Select a device to start a terminal.";
  historyLines = [];
  index = 0;
  if (active) send("terminal", { name: active, line: "" });
  label();
}
function label() {
  $("label").textContent =
    tab === "terminal" ? active || "" : cursor + " / " + events.length;
}
function panel(t) {
  tab = t;
  $("bottom").classList.remove("fold");
  $("shell").hidden = t !== "terminal";
  $("trace").hidden = $("filter").hidden = t === "terminal";
  for (const id of ["terminal", "events"])
    $(id).classList.toggle("active", id === t);
  trace();
  label();
}
function focusShell() {
  panel("terminal");
  $("line").focus();
}
function run(line) {
  if (active) {
    focusShell();
    send("terminal", { name: active, line });
  }
}
on("terminal", focusShell);
on("events", () => panel("events"));
on("collapse", () => $("bottom").classList.toggle("fold"));
$("command").onsubmit = (e) => {
  e.preventDefault();
  run($("line").value);
  $("line").value = "";
};
$("line").onkeydown = (e) => {
  const el = e.target;
  if (e.shiftKey && e.key === "Enter" && el.value.startsWith("ping ")) {
    e.preventDefault();
    send("queue", { name: active, target: el.value.slice(5) });
    return;
  }
  if (e.key === "Tab") {
    e.preventDefault();
    send("tab", { name: active, line: el.value });
  }
  if (e.key === "?") {
    e.preventDefault();
    run(el.value + "?");
  }
  if (e.key === "ArrowUp" || e.key === "ArrowDown") {
    e.preventDefault();
    index = Math.max(
      0,
      Math.min(historyLines.length, index + (e.key === "ArrowUp" ? -1 : 1)),
    );
    el.value = historyLines[index] || "";
  }
  if (e.ctrlKey && e.key === "u") {
    e.preventDefault();
    el.value = "";
  }
};
function detail(e) {
  $("right").hidden = false;
  $("details").innerHTML =
    "<h3>Packet inspector</h3><h4>" +
    esc(e.kind) +
    " · " +
    e.time +
    " ns</h4><p>" +
    esc(e.node) +
    " " +
    esc(e.port) +
    "</p><pre>" +
    esc(e.text) +
    "</pre>" +
    (e.flight
      ? "<h4>Delivery</h4>" +
        esc(e.flight.to.node) +
        " · " +
        esc(e.flight.to.port) +
        "<p>" +
        e.flight.bytes +
        " bytes on wire<br>" +
        e.flight.ns +
        " ns to arrival</p>"
      : "");
}
function trace() {
  label();
  if (tab !== "events") return;
  const f = $("filter").value;
  $("trace").innerHTML = events
    .map((e, i) =>
      f === "All events" ||
      e.kind === f ||
      (["STP", "DTP", "VTP", "CDP", "LLDP", "IGMP", "MLD", "QinQ", "ACL", "RIP", "OSPF", "NAT"].includes(f) && e.text.startsWith(f)) ||
      (e.flight && e.text.toUpperCase().includes(f.toUpperCase()))
        ? '<button class="row" data-event="' +
          i +
          '"><span>' +
          (e.time / 1e6).toFixed(4) +
          " ms</span><b>" +
          esc(e.kind) +
          "</b>" +
          esc(e.node) +
          " · " +
          esc(e.text) +
          "</button>"
        : "",
    )
    .join("");
}
$("filter").onchange = trace;
$("trace").onclick = (e) => {
  const row = e.target.closest("[data-event]");
  if (row) {
    cursor = +row.dataset.event;
    stop();
    one();
    animate();
  }
};
function stop() {
  playing = false;
  $("play").textContent = "▶ Play";
}
function one() {
  if (cursor >= events.length) {
    if (view.pending && !waiting) {
      waiting = true;
      send("step", { count: playing ? 32 : 1 });
    } else if (!waiting) stop();
    return;
  }
  const e = events[cursor++];
  label();
  $("trace").querySelector(".active")?.classList.remove("active");
  const row = $("trace").querySelector('[data-event="' + (cursor - 1) + '"]');
  row?.classList.add("active");
  row?.scrollIntoView({ block: "nearest" });
  const speed = parseFloat($("speed").value);
  const duration = (e.flight ? e.flight.display : 75) / speed;
  next = performance.now() + duration;
  if (e.flight) {
    flight = { e, start: performance.now(), duration };
    $("dots").innerHTML =
      '<circle fill="#ffe488" stroke="#ef9d39" stroke-width="2" r="6"/>';
  }
  if (!playing) detail(e);
}
function frame(now) {
  if (playing && !flight && now >= next) one();
  if (flight) {
    const { e, start, duration } = flight,
      t = Math.min(1, Math.max(0, (now - start) / duration));
    const [u, v] = nodes.get(e.node).pos,
      [m, n] = nodes.get(e.flight.to.node).pos;
    $("dots").firstChild.setAttribute(
      "transform",
      "translate(" + (u + (m - u) * t) + " " + (v + (n - v) * t) + ")",
    );
    if (t === 1) {
      flight = null;
      $("dots").replaceChildren();
    }
  }
  if (playing || flight) requestAnimationFrame(frame);
  else scheduled = false;
}
let scheduled = false;
function animate() {
  if (!scheduled) {
    scheduled = true;
    requestAnimationFrame(frame);
  }
}
on("skip", () => {
  if (playing) $("play").click();
  send("skip");
});
on("step", () => {
  stop();
  panel("events");
  one();
  animate();
});
on("play", () => {
  if (playing) return stop();
  if (cursor === events.length && !view.pending) cursor = 0;
  playing = true;
  next = 0;
  $("play").textContent = "Ⅱ Pause";
  panel("events");
  animate();
});
setTool("select");
