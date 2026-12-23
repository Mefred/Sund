// Local authoring and progress. Rust validates and evaluates every predicate.
function activityPanel() {
  const dialog = $("activityDialog"),
    a = view.activity;
  const types = {
    connectivity: [
      "Ping from PC",
      "pc",
      ["to", "Destination IPv4"],
      ["min_success_pct", "Minimum success %", 100],
    ],
    "interface-address": [
      "Interface subnet",
      null,
      ["interface", "Interface"],
      ["network", "Network"],
      ["mask", "Mask", "255.255.255.0"],
    ],
    "access-vlan": [
      "Access VLAN",
      "switch",
      ["interface", "Interface"],
      ["vlan", "VLAN", 1],
    ],
    "trunk-vlan": [
      "Allowed trunk VLAN",
      "switch",
      ["interface", "Interface"],
      ["vlan", "VLAN", 1],
    ],
    "pat-echo": [
      "Ping through PAT",
      "router",
      ["from", "Inside PC"],
      ["to", "Outside IPv4"],
      ["global", "Expected global IPv4"],
    ],
    "dhcp6-lease": ["DHCPv6 lease", "pc", ["server", "Router name"]],
    "ipv6-echo": ["IPv6 echo (4/4)", "pc", ["to", "Destination IPv6"]],
    "dhcp-lease": [
      "Acquire DHCP lease",
      "pc",
      ["server", "Server IPv4"],
      ["gateway", "Gateway IPv4"],
    ],
    "dns-answer": [
      "Resolve DNS A record",
      "pc",
      ["name", "Domain name"],
      ["address", "Expected IPv4"],
    ],
    "acl-deny": [
      "Explicit ACL denial",
      "router",
      ["list", "ACL number", 101],
      ["from", "Source PC"],
      ["to", "Destination IPv4"],
    ],
    "mst-root": [
      "MST regional root",
      "switch",
      ["vlan", "VLAN", 10],
      ["instance", "Instance", 1],
    ],
    "guarded-access": ["Secured DHCP binding", "switch", ["interface", "Interface"], ["vlan", "VLAN", 1]],
    "discovery-neighbor": ["Live neighbor", "switch", ["interface", "Interface"], ["protocol", "cdp or lldp", "lldp"], ["neighbor", "Remote system"]],
    "vtp-learned": ["VTP client update", "switch", ["domain", "Domain"], ["vlan", "VLAN", 10]],
    "voice-vlan": ["Voice VLAN", "switch", ["interface", "Interface"], ["vlan", "VLAN", 20]],
    "tunnel-vlan": ["Service VLAN", "switch", ["interface", "Interface"], ["vlan", "VLAN", 200]],
    "stp-root": ["STP root bridge", "switch"],
    "stp-protection": [
      "STP protection state",
      "switch",
      ["interface", "Interface"],
      ["state", "Expected state", "root-inconsistent"],
    ],
    "stp-alternate": [
      "STP alternate blocking",
      "switch",
      ["interface", "Interface"],
    ],
    "port-security": [
      "Port security",
      "switch",
      ["interface", "Interface"],
      ["maximum", "Secure maximum", 1],
    ],
    "ether-channel": [
      "Bundled members",
      "switch",
      ["group", "Channel group", 1],
      ["mode", "Member mode", "active"],
      ["members", "Minimum bundled members", 2],
    ],
    "ospf-election": [
      "OSPF election",
      "router",
      ["interface", "Interface"],
      ["dr", "DR address"],
      ["bdr", "Backup DR address"],
    ],
    "ospf-route": [
      "OSPF route",
      "router",
      ["destination", "Destination IPv4"],
      ["gateway", "Expected next hop"],
    ],
    route: [
      "Active route",
      "router",
      ["destination", "Destination IPv4"],
      ["gateway", "Expected gateway"],
    ],
  };
  function objective(o = {}) {
    const item = document.createElement("fieldset");
    item.innerHTML =
      '<legend>Objective</legend><label>Title<input name="title" required></label><label>Points<input type="number" min="1" max="65535" name="points" required></label><label>Requires #<input type="number" min="1" name="requires" placeholder="Optional"></label><label>Check<select name="type"></select></label><label>Device<select required name="source"></select></label><div class="parameters"></div><label>Hint<input name="hint"></label><button type="button">Remove</button>';
    const field = (n) => item.querySelector('[name="' + n + '"]');
    const c = o.check || {};
    field("title").value = o.title || "";
    field("points").value = o.points || 10;
    field("requires").value = o.requires == null ? "" : o.requires + 1;
    field("hint").value = o.hint || "";
    for (const [key, [label]] of Object.entries(types))
      field("type").add(new Option(label, key));
    field("type").value = c.type || "connectivity";
    function populate() {
      const [, kind, ...fields] = types[field("type").value];
      const source = field("source");
      source.replaceChildren();
      for (const n of view.nodes.filter((n) =>
        kind ? n.kind === kind : n.kind !== "switch" && n.kind !== "hub",
      ))
        source.add(
          new Option(n.name, n.name, false, n.name === (c.device || c.from)),
        );
      if (!source.options.length)
        source.add(new Option("Place a compatible device", ""));
      const params = item.querySelector(".parameters");
      params.replaceChildren();
      for (const [key, label, initial] of fields) {
        const box = document.createElement("label");
        box.textContent = label;
        const el = document.createElement(key === "mode" ? "select" : "input");
        if (key === "mode")
          for (const mode of ["active", "passive", "on", "auto", "desirable"])
            el.add(new Option(mode, mode));
        el.name = key;
        el.required = true;
        if (typeof initial === "number") {
          el.type = "number";
          el.min = 1;
          el.max =
            key === "group"
              ? 4096
              : key === "list"
                ? 2699
                : key === "min_success_pct"
                  ? 100
                  : 4094;
        }
        el.value = c[key] ?? initial ?? "";
        box.append(el);
        params.append(box);
      }
    }
    field("type").onchange = populate;
    populate();
    item.querySelector("button").onclick = () => {
      item.remove();
      renumber();
    };
    $("goals").append(item);
    renumber();
  }
  function renumber() {
    dialog
      .querySelectorAll("legend")
      .forEach((el, i) => (el.textContent = "Objective " + (i + 1)));
  }
  $("goals").replaceChildren();
  $("instructions").value = a?.instructions || "";
  $("feedback").value = a?.feedback || "";
  $("progress").textContent = a
    ? "Best " +
      a.best +
      " / " +
      a.objectives.reduce((v, o) => v + o.points, 0) +
      " · " +
      a.attempts +
      " attempts"
    : "Local checks are visible to anyone with this file.";
  $("grade").disabled = !a;
  for (const o of a?.objectives || [{}]) objective(o);
  on("addGoal", () => objective());
  on("grade", () => {
    dialog.close();
    send("grade");
  });
  $("author").onsubmit = (e) => {
    e.preventDefault();
    const objectives = [...dialog.querySelectorAll("fieldset")].map((item) => {
      const v = (k) => item.querySelector('[name="' + k + '"]').value;
      const type = v("type");
      const check = {
        type,
        [type === "connectivity" ? "from" : "device"]: v("source"),
      };
      for (const input of item.querySelectorAll(
        ".parameters input, .parameters select",
      ))
        check[input.name] =
          input.type === "number" ? +input.value : input.value.trim();
      return {
        title: v("title"),
        points: +v("points"),
        requires: v("requires") ? +v("requires") - 1 : null,
        hint: v("hint"),
        check,
      };
    });
    const activity = objectives.length
      ? {
          instructions: $("instructions").value,
          feedback: $("feedback").value,
          objectives,
        }
      : null;
    if (
      a &&
      !confirm("Replace the saved objectives and clear recorded scores?")
    )
      return;
    send("activity", { activity });
  };
  dialog.showModal();
}
on("activity", activityPanel);
