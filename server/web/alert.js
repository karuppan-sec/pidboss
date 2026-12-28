"use strict";

// The page about one alert: what happened, the processes around it, what is
// known about the rule, and what can be done.

const SVG = "http://www.w3.org/2000/svg";
const NODE = { width: 188, height: 56, gapX: 18, gapY: 44 };
const GROUP_FROM = 4;
const WAITING = ["waiting", "sent"];
const DOING = { connected: "Connected to", accepted: "Accepted from", looked_up: "Looked up", wrote: "Wrote", deleted: "Deleted", renamed: "Renamed", registry: "Changed in the registry", opened: "Reached into other programs", injected: "Started code in other programs" };
const DOING_ORDER = Object.keys(DOING);
const ACTION = { stop: "Stop program", freeze: "Freeze program", thaw: "Let program go on", block: "Block program", unblock: "Allow program again", command: "Command", quarantine: "Quarantine file", restore: "Put file back", isolate: "Isolate machine", release: "Reconnect machine", unlock: "Allow stopping PIDboss", lock: "Keep PIDboss running", fingerprint: "Read file details" };
const OUTCOME = { waiting: "Waiting for the machine", sent: "Sent, waiting for the answer", done: "Done", failed: "Failed", cancelled: "Cancelled", expired: "Expired, the machine did not answer" };

const exact = (ms) => `${new Date(ms).toLocaleTimeString()}.${String(ms % 1000).padStart(3, "0")}`;
const rank = (level) => LEVELS.indexOf(level);
const isWindowsFile = (path) => /^c:\\windows\\/i.test(path) && !/^c:\\windows\\(temp|tasks)\\/i.test(path);

function since(ms, zero) {
  const d = (ms - zero) / 1000;
  const size = Math.abs(d);
  const text = size < 60 ? `${size.toFixed(1)} s` : size < 3600 ? `${Math.floor(size / 60)} min ${Math.round(size % 60)} s` : size < 86400 ? `${(size / 3600).toFixed(1)} h` : `${(size / 86400).toFixed(1)} days`;
  return size < 0.05 ? "alert" : `${d < 0 ? "−" : "+"}${text}`;
}

function copyButton(text, label = "Copy") {
  const button = el("button", { class: "plain small", type: "button" }, label);
  button.addEventListener("click", async () => {
    if (navigator.clipboard) await navigator.clipboard.writeText(text);
    else {
      const holder = el("textarea", { class: "offscreen" });
      holder.value = text;
      (button.closest("dialog") ?? document.body).append(holder);
      holder.select();
      document.execCommand("copy");
      holder.remove();
    }
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = label; }, 1500);
  });
  return button;
}

// --- the processes of an alert, ready for drawing

/// Older sensors send only the names of the ancestors.
function processesOf(data) {
  const body = data.alert.body;
  const all = [data.alert, ...data.related].filter((a) => a.body.kind !== "incident");
  let nodes = data.story?.nodes?.map((n) => ({ ...n, alerts: [] })) ?? [];
  if (!nodes.length && body.lineage?.length) {
    nodes = body.lineage.map((image, i) => {
      const last = i === body.lineage.length - 1;
      return { key: String(i), parent: i ? String(i - 1) : null, pid: last ? body.pid : null, start: null, end: null, image, command_line: last ? body.command_line : "", doings: { counts: {}, latest: [] }, alerts: last ? [data.alert] : [], bare: true };
    });
  }
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  for (const a of all) byKey.get(a.body.process)?.alerts.push(a);
  // The machine's own word on this follows within a minute.
  for (const a of data.actions.filter((a) => a.kind === "stop" && a.state === "done")) {
    for (const [, image, pid] of (a.result?.stopped ?? []).map((s) => /^(.*) \((\d+)\)$/.exec(s)).filter(Boolean)) {
      const n = nodes.findLast((n) => n.pid === Number(pid) && n.start <= a.finished && fileName(n.image).toLowerCase() === fileName(image).toLowerCase());
      if (n) n.end ??= a.finished;
    }
  }
  for (const n of nodes) {
    n.name = fileName(n.image) || (n.pid ? `Process ${n.pid}` : "Unknown");
    n.above = byKey.get(n.parent) ?? null;
    n.level = n.alerts.reduce((worst, a) => rank(a.body.level) > rank(worst) ? a.body.level : worst, "informational");
    n.findings = compareWithNormal(n.image, n.above?.image);
  }
  let main = byKey.get(body.process) ?? nodes.find((n) => n.alerts.some((a) => a.id === data.alert.id));
  // An incident stands for a whole tree. Begin with its worst process.
  if (body.kind === "incident" && !main?.alerts.length) {
    main = [...nodes].sort((a, b) => rank(b.level) - rank(a.level) || b.alerts.length - a.alerts.length)[0] ?? main;
  }
  return { nodes, byKey, main: main ?? nodes.at(-1) ?? null };
}

/// Many quiet copies of one program become one box, until someone opens it.
function grouped(nodes, opened) {
  const children = new Map();
  for (const n of nodes) {
    const parent = n.above?.key ?? "";
    children.set(parent, [...(children.get(parent) ?? []), n]);
  }
  const out = [];
  for (const [parent, list] of children) {
    const alike = new Map();
    for (const n of list) {
      if (n.alerts.length || children.has(n.key)) out.push(n);
      else alike.set(n.name.toLowerCase(), [...(alike.get(n.name.toLowerCase()) ?? []), n]);
    }
    for (const [name, same] of alike) {
      const key = `${parent}/${name}`;
      if (same.length < GROUP_FROM || opened.has(key)) out.push(...same);
      else out.push({ key, group: same, name: same[0].name, above: same[0].above, alerts: [], start: same[0].start });
    }
  }
  return out;
}

// --- drawing a tree

/// items: { key, above (key or null) }. box(item) gives the content.
function drawTree(items, { box, pick, chosen, hot = new Set(), animate, label }) {
  const at = new Map(items.map((item) => [item.key, { item, below: [], depth: 0 }]));
  const tops = [];
  for (const spot of at.values()) {
    const parent = at.get(spot.item.above);
    if (parent) { parent.below.push(spot); spot.over = parent; } else tops.push(spot);
  }
  let column = 0;
  let deepest = 0;
  const place = (spot, depth) => {
    spot.depth = depth;
    deepest = Math.max(deepest, depth);
    spot.below.sort((a, b) => (a.item.start ?? 0) - (b.item.start ?? 0));
    for (const next of spot.below) place(next, depth + 1);
    spot.x = spot.below.length ? (spot.below[0].x + spot.below.at(-1).x) / 2 : column++;
  };
  for (const top of tops) place(top, 0);
  const left = (spot) => spot.x * (NODE.width + NODE.gapX) + 8;
  const top = (spot) => spot.depth * (NODE.height + NODE.gapY) + 8;
  const width = Math.max(1, column) * (NODE.width + NODE.gapX) + 16 - NODE.gapX;
  const height = (deepest + 1) * (NODE.height + NODE.gapY) - NODE.gapY + 16;
  const pause = Math.min(90, 500 / (deepest + 1));

  const lines = document.createElementNS(SVG, "svg");
  lines.setAttribute("width", width);
  lines.setAttribute("height", height);
  lines.setAttribute("aria-hidden", "true");
  const canvas = el("div", { class: `canvas${animate ? " grow" : ""}`, role: "tree", "aria-label": label });
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;
  canvas.append(lines);
  // In reading order, for the keyboard and for screen readers.
  const walk = (spot) => {
    const { item, over } = spot;
    if (over) {
      const [x1, y1] = [left(over) + NODE.width / 2, top(over) + NODE.height];
      const [x2, y2] = [left(spot) + NODE.width / 2, top(spot)];
      const middle = (y1 + y2) / 2;
      const line = document.createElementNS(SVG, "path");
      line.setAttribute("d", `M${x1} ${y1} C${x1} ${middle} ${x2} ${middle} ${x2} ${y2}`);
      line.setAttribute("pathLength", "1");
      line.setAttribute("class", hot.has(item.key) && hot.has(over.item.key) ? "line hot" : "line");
      line.style.setProperty("--wait", `${(spot.depth - 0.5) * pause}ms`);
      lines.append(line);
    }
    const node = el("button", {
      class: ["node", ...(item.classes ?? []), item.key === chosen && "chosen", hot.has(item.key) && "hot"].filter(Boolean).join(" "),
      type: "button",
      role: "treeitem",
      "aria-level": spot.depth + 1,
      "aria-selected": String(item.key === chosen),
      onclick: () => pick(item),
    }, box(item));
    node.style.left = `${left(spot)}px`;
    node.style.top = `${top(spot)}px`;
    node.style.setProperty("--wait", `${spot.depth * pause}ms`);
    canvas.append(node);
    spot.below.forEach(walk);
  };
  tops.forEach(walk);
  return canvas;
}

/// Shows the chosen box without moving the page itself.
function reveal(scroller) {
  const node = scroller.querySelector(".chosen");
  if (!node) return;
  scroller.scrollLeft = node.offsetLeft + node.offsetWidth / 2 - scroller.clientWidth / 2;
  scroller.scrollTop = node.offsetTop + node.offsetHeight / 2 - scroller.clientHeight / 2;
}

// --- acting on a machine

/// Why nothing can be done right now, or null.
function cannotAct(machine, now) {
  if (!machine) return "This machine was removed from PIDboss, so nothing can be done to it from here.";
  if (!machine.status) return "This machine has just joined. It can take orders within a minute.";
  if (machine.status.responds !== true) return "The sensor on this machine is too old to take orders. Update it first.";
  if (now - machine.last_seen >= ONLINE_MS) return "This machine is offline. An order to isolate it waits up to 7 days, any other for an hour.";
  return null;
}

/// Every order is confirmed first, and says what it does to the machine.
function askThenOrder({ title, text, warning, options = [], button, orders }, done) {
  const boxes = options.map((o) => el("input", { type: "checkbox", checked: o.on }));
  const send = el("button", {
    class: "main danger",
    onclick: run(async () => {
      send.disabled = true;
      try {
        for (const order of orders(...boxes.map((b) => b.checked))) await api("/api/actions", order);
        $("dialog").close();
      } finally {
        send.disabled = false;
      }
      await done();
    }),
  }, button);
  dialog(
    el("h1", {}, title),
    el("p", {}, text),
    options.map((o, i) => el("label", { class: "check" }, boxes[i], o.text)),
    warning && el("p", { class: "note" }, warning),
    el("div", { class: "actions" }, send, el("button", { onclick: () => $("dialog").close() }, "Cancel")),
  );
}

function orderStop(alert, process, done) {
  askThenOrder({
    title: `Stop ${process.name} on ${alert.machine}?`,
    text: `Process ${process.pid} ends at once. Unsaved work in it is lost. The sensor first makes sure that it is still the same process.`,
    options: [{ text: "Also stop everything it started", on: true }],
    button: "Stop it",
    orders: (children) => [stopOrder(alert, process, children)],
  }, done);
}

function orderFreeze(alert, process, done) {
  askThenOrder({
    title: `Freeze ${process.name} on ${alert.machine}?`,
    text: `Process ${process.pid} stops doing anything, but stays in memory, so nothing it knows is lost. You can let it go on later under Response.`,
    options: [{ text: "Also freeze everything it started", on: true }],
    button: "Freeze it",
    orders: (children) => [{ ...stopOrder(alert, process, children), kind: "freeze" }],
  }, done);
}

function orderBlock(alert, path, done) {
  askThenOrder({
    title: `Block ${fileName(path)} on ${alert.machine}?`,
    text: "This exact program cannot start there any more, whatever its name and wherever its file lies. If it runs right now, it goes on until you stop it.",
    warning: "A changed version of it counts as another program. The sensor refuses to block copies of Windows' own programs.",
    button: "Block it",
    orders: () => [{ machine: alert.machine_id, alert: alert.id, kind: "block", target: { path } }],
  }, done);
}

const stopOrder = (alert, p, children) =>
  ({ machine: alert.machine_id, alert: alert.id, kind: "stop", target: { pid: p.pid, image: p.image, seen: p.start ?? alert.ts, children } });

function orderQuarantine(alert, path, process, done) {
  const runs = process && !process.end;
  askThenOrder({
    title: `Quarantine ${fileName(path)}?`,
    text: `The file is taken from ${path} on ${alert.machine} and kept in a scrambled form that cannot run. You can put it back later under Response.`,
    warning: isWindowsFile(path) ? "This looks like a part of Windows. The sensor refuses files that belong to Windows itself." : null,
    options: runs ? [{ text: "Stop the program first, with everything it started. A running file cannot be moved", on: true }] : [],
    button: "Quarantine",
    orders: (stopFirst) => [
      ...(stopFirst ? [stopOrder(alert, process, true)] : []),
      { machine: alert.machine_id, alert: alert.id, kind: "quarantine", target: { path } },
    ],
  }, done);
}

function orderIsolation(machine, isolated, alertId, done) {
  askThenOrder(isolated ? {
    title: `Reconnect ${machine.name}?`,
    text: "It gets its normal network access back.",
    button: "Reconnect",
    orders: () => [{ machine: machine.id, alert: alertId, kind: "release", target: {} }],
  } : {
    title: `Isolate ${machine.name}?`,
    text: "It loses all network access except the connection to this server, also after a restart. Whoever works on it is cut off from the internet, shared folders and printers.",
    warning: "If the sensor cannot reach this server within two minutes afterwards, it undoes the isolation by itself.",
    button: "Isolate",
    orders: () => [{ machine: machine.id, alert: alertId, kind: "isolate", target: {} }],
  }, done);
}

// The machine asks this server whether its services may be stopped. Someone who
// has taken it over could click nothing here, and that is the point.
function orderUnlock(machine, open, done) {
  askThenOrder(open ? {
    title: `Protect PIDboss on ${machine.name} again?`,
    text: "Its services cannot be stopped any more, and start again if they were.",
    button: "Protect",
    orders: () => [{ machine: machine.id, alert: null, kind: "lock", target: {} }],
  } : {
    title: `Allow stopping PIDboss on ${machine.name}?`,
    text: "For 15 minutes, an administrator of that machine can stop, update or uninstall it. After that it protects itself again, and starts again if it was only stopped.",
    warning: "Do this only if you, or someone you know, is about to work on it.",
    button: "Allow for 15 minutes",
    orders: () => [{ machine: machine.id, alert: null, kind: "unlock", target: {} }],
  }, done);
}

function actionTarget(a) {
  const t = a.target;
  if (a.kind === "command") return t.line;
  if (a.kind === "thaw") return `${fileName(t.processes?.[0]?.image ?? "")} (${t.processes?.[0]?.pid})`;
  if (a.kind === "stop" || a.kind === "freeze") return `${fileName(t.image ?? "")} (${t.pid})${t.children ? " and what it started" : ""}`;
  return t.path ?? a.result?.item?.path ?? "";
}

function actionLine(a, now, done, withMachine) {
  const open = WAITING.includes(a.state);
  const colour = a.state === "done" ? "good" : a.state === "failed" || a.state === "expired" ? "high" : "dim";
  return el("div", { class: "card line" },
    el("div", { class: "grow" },
      el("strong", {}, ACTION[a.kind] ?? a.kind), actionTarget(a) && ` ${actionTarget(a)}`,
      el("div", { class: colour }, OUTCOME[a.state] ?? a.state, a.result?.text && a.result.text !== "Done." && `: ${a.result.text}`),
      a.result?.stopped?.length > 1 && el("details", {}, el("summary", { class: "dim" }, `${a.result.stopped.length} processes`), el("pre", {}, a.result.stopped.join("\n"))),
      el("div", { class: "dim" }, [withMachine && a.machine, ago(a.created, now)].filter(Boolean).join(" · "))),
    withMachine && a.alert && el("a", { href: `#alert/${a.alert}` }, "Alert"),
    a.state === "waiting" && el("button", { onclick: run(async () => { await api(`/api/actions/${a.id}/cancel`, {}); await done(); }) }, "Cancel"),
    open && el("span", { class: "spin", "aria-hidden": "true" }),
    a.kind === "quarantine" && a.state === "done" && !a.restored && el("button", {
      onclick: () => askThenOrder({
        title: `Put ${fileName(a.target.path)} back?`,
        text: `It returns to ${a.target.path} and can run again.`,
        button: "Put it back",
        orders: () => [{ machine: a.machine_id, alert: a.alert, kind: "restore", target: { item: a.result.item.id } }],
      }, done),
    }, "Put back"),
    a.kind === "freeze" && a.state === "done" && !a.restored && el("button", {
      onclick: () => askThenOrder({
        title: `Let ${fileName(a.target.image)} go on?`,
        text: "It continues where it was frozen, with everything it had started.",
        button: "Let it go on",
        orders: () => [{ machine: a.machine_id, alert: a.alert, kind: "thaw", target: { processes: a.result.frozen } }],
      }, done),
    }, "Let it go on"),
    a.kind === "block" && a.state === "done" && !a.restored && el("button", {
      onclick: () => askThenOrder({
        title: `Allow ${fileName(a.target.path)} again?`,
        text: `It can start again on ${a.machine}.`,
        button: "Allow it",
        orders: () => [{ machine: a.machine_id, alert: a.alert, kind: "unblock", target: { sha256: a.result.item.sha256 } }],
      }, done),
    }, "Allow again"),
    a.kind === "command" && withMachine && el("a", { href: `#remote/${a.machine_id}` }, "Answer"));
}

/// Marks what was undone since: files put back, programs that go on or may
/// start again. The latest action comes first.
function withRestored(actions) {
  const undone = new Set();
  const under = (a, kind, what) => `${a.machine_id}/${kind}/${what}`;
  const process = (p) => `${p?.pid}-${p?.created}`;
  return actions.map((a) => {
    const counts = !["failed", "cancelled", "expired"].includes(a.state);
    if (counts && a.kind === "restore") undone.add(under(a, "quarantine", a.target.item));
    if (counts && a.kind === "thaw") undone.add(under(a, "freeze", process(a.target.processes?.[0])));
    if (counts && a.kind === "unblock") undone.add(under(a, "block", a.target.sha256));
    const what = { quarantine: a.result?.item?.id, freeze: process(a.result?.frozen?.[0]), block: a.result?.item?.sha256 }[a.kind];
    return { ...a, restored: undone.has(under(a, a.kind, what)) };
  });
}

/// Looks more often while an order is under way.
function hurryWhile(pending, refresh) {
  let left = 60;
  const look = async () => {
    if (!pending() || left-- <= 0) return;
    await refresh().catch(() => {});
    setTimeout(look, 1000);
  };
  setTimeout(look, 600);
}

// --- parts of the page

function sentence(data, main) {
  const b = data.alert.body;
  if (b.kind === "incident") {
    const n = data.related.filter((a) => a.body.kind !== "incident").length;
    return `Several suspicious things happened in one family of processes: ${n} alert${n === 1 ? "" : "s"} below ${main ? fileName(b.image) : "one program"}. Together they passed the threshold for an incident.`;
  }
  if (!main) return data.rule?.description ?? "This comes from a Windows log record, not from a process that PIDboss saw.";
  const by = main.above ? `, started by ${main.above.name}` : "";
  const as = main.user ? `, running as ${main.user}` : "";
  const now = main.bare ? "" : main.end ? ` It ended ${since(main.end, main.start).replace("+", "")} after its start.` : " As far as we know, it is still running.";
  return `${main.name}${by}${as}, did what this rule looks for.${now}`;
}

/// What an analyst would look at next, from what is known here.
function nextSteps(data, main) {
  const steps = [];
  const add = (text) => steps.push(text);
  if (main) {
    main.findings.filter((f) => !f.ok).forEach((f) => add(f.text));
    const odd = data.nodes.filter((n) => n !== main && n.findings.some((f) => !f.ok));
    if (odd.length) add(`Also unusual in this tree: ${[...new Set(odd.map((n) => n.name))].slice(0, 4).join(", ")}. Select them to see why.`);
    const c = main.doings.counts;
    if (c.connected) add(`It opened ${c.connected} network connection${c.connected === 1 ? "" : "s"}. Check whether you know the addresses.`);
    if (c.wrote) add(`It wrote ${c.wrote} file${c.wrote === 1 ? "" : "s"}. Look for programs or scripts among them.`);
    if (c.registry) add("It changed the registry. Entries under Run or Services start again with Windows.");
    if (/\s-(e|en|enc|enco|encod|encode|encodedcommand)\s/i.test(main.command_line ?? "")) add("The command is encoded. Its decoded text is below the command.");
  }
  if (data.seen.rule.false_alarms > data.seen.rule.alerts / 2) add(`${data.seen.rule.false_alarms} of ${data.seen.rule.alerts} alerts from this rule were called false alarms before.`);
  add("Ask the person using the machine whether they did this.");
  return steps;
}

/// The text inside `powershell -EncodedCommand …`, for reading only.
function decoded(command) {
  const match = /\s[-/](?:e|en|enc|enco|encod|encode|encoded\w*)\s+["']?([A-Za-z0-9+/=]{16,})/i.exec(command ?? "");
  if (!match) return null;
  try {
    const bytes = Uint8Array.from(atob(match[1]), (c) => c.charCodeAt(0));
    const text = new TextDecoder("utf-16le", { fatal: true }).decode(bytes);
    return /[\x20-\x7e]{4}/.test(text) ? text : null;
  } catch {
    return null;
  }
}

const facts = (...pairs) => el("dl", { class: "facts" }, pairs.filter(([, v]) => v != null && v !== "" && v !== false).map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, v))));

function commandBlock(command) {
  const inside = decoded(command);
  return [
    el("div", { class: "headed" }, el("h3", {}, "Command"), copyButton(command)),
    el("pre", {}, command),
    inside && [el("div", { class: "headed" }, el("h3", {}, "Decoded"), copyButton(inside)), el("pre", {}, inside)],
  ];
}

function processPanel(p, data, page) {
  if (p.group) {
    return el("aside", { class: "panel side" },
      el("h2", {}, `${p.group.length} × ${p.name}`),
      el("p", { class: "dim" }, "None of these raised an alert or started anything."),
      el("button", { onclick: () => page.open(p) }, "Show them one by one"));
  }
  const doings = DOING_ORDER.filter((kind) => p.doings.counts[kind]);
  const hash = data.actions.find((a) => a.kind === "fingerprint" && a.target.path === p.image && a.state !== "expired");
  const reading = hash && WAITING.includes(hash.state);
  return el("aside", { class: "panel side", "aria-label": "Selected process" },
    el("div", { class: "headed" }, el("h2", {}, p.name), !p.bare && el("span", { class: p.end ? "dim" : "good" }, p.end ? "Ended" : "Running")),
    facts(
      ["Path", p.image],
      ["Process", p.pid],
      ["Account", p.user],
      ["Rights", p.integrity && { System: "System, full control", High: "High, administrator", Medium: "Medium, ordinary user", Low: "Low, restricted" }[p.integrity] || p.integrity],
      ["Started", p.start ? (p.seen_start ? time(p.start) : "Before the sensor did") : null],
      ["Ended", p.end && time(p.end)],
      ["Says it is", [p.description, p.company].filter(Boolean).join(", by ")],
      ["Built as", p.original_name && p.original_name.toLowerCase() !== p.name.toLowerCase() ? el("span", { class: "high" }, `${p.original_name}, so the file was renamed`) : null],
    ),
    p.findings.length > 0 && [el("h3", {}, "Compared with normal Windows"), el("ul", { class: "findings" }, p.findings.map((f) => el("li", { class: f.ok ? "good" : "high" }, f.text)))],
    p.command_line && commandBlock(p.command_line),
    p.alerts.length > 0 && [el("h3", {}, `Alerts (${p.alerts.length})`), el("div", { class: "list" }, p.alerts.map((a) => row(a, data.now, () => { location.hash = `alert/${a.id}`; }, a.id === data.alert.id)))],
    doings.length > 0 && [
      el("h3", {}, "What it did"),
      doings.map((kind) => {
        const latest = p.doings.latest.filter((d) => d.kind === kind);
        return el("details", { open: kind === "connected" || kind === "looked_up" },
          el("summary", {}, `${DOING[kind] ?? kind} (${p.doings.counts[kind].toLocaleString()})`),
          el("ul", { class: "doings" }, latest.map((d) => el("li", { title: time(d.ts) }, d.what,
            kind === "wrote" && page.canAct && el("button", { class: "plain small", onclick: () => orderQuarantine(data.alert, d.what, null, page.reload) }, "Quarantine…")))),
          p.doings.counts[kind] > latest.length && el("p", { class: "dim" }, "Only the latest, without repeats."));
      }),
    ],
    hash?.result?.item && [
      el("div", { class: "headed" }, el("h3", {}, "File"), copyButton(hash.result.item.sha256, "Copy SHA-256")),
      el("pre", {}, hash.result.item.sha256),
      facts(["Size", `${hash.result.item.size.toLocaleString()} bytes`], ["Created", time(hash.result.item.created)], ["Changed", time(hash.result.item.modified)]),
      el("a", { href: `https://www.virustotal.com/gui/file/${hash.result.item.sha256}`, target: "_blank", rel: "noopener noreferrer" }, "Look the fingerprint up on VirusTotal"),
    ],
    hash?.state === "failed" && el("p", { class: "high" }, hash.result?.text),
    page.canAct && el("div", { class: "actions" },
      !p.end && p.pid > 4 && el("button", { onclick: () => orderFreeze(data.alert, p, page.reload) }, "Freeze…"),
      !p.end && p.pid > 4 && el("button", { onclick: () => orderStop(data.alert, p, page.reload) }, "Stop…"),
      p.image.includes("\\") && data.machine?.status?.kernel && el("button", { onclick: () => orderBlock(data.alert, p.image, page.reload) }, "Block…"),
      p.image.includes("\\") && el("button", { onclick: () => orderQuarantine(data.alert, p.image, p, page.reload) }, "Quarantine file…"),
      p.image.includes("\\") && !hash?.result?.item && el("button", {
        disabled: reading,
        onclick: run(async () => {
          await api("/api/actions", { machine: data.alert.machine_id, alert: data.alert.id, kind: "fingerprint", target: { path: p.image } });
          await page.reload();
        }),
      }, reading ? "Reading…" : "File details")),
  );
}

function normalPanel(n, seen) {
  return el("aside", { class: "panel side", "aria-label": "How Windows normally does it" },
    el("h2", {}, n.name),
    el("p", {}, n.what),
    facts(
      ["Path", normalPath(n) ? (n.elsewhere ? "Its own program folder" : normalPath(n)) : n.group ? null : "None"],
      ["Started by", n.by ? `${n.by}${n.gone ? ", which has ended by then, so tools show no parent" : ""}` : "Nothing"],
      ["Account", n.user], ["How many", n.count], ["When", n.when]),
    seen.length > 0 && [el("h3", {}, "In this alert"), seen.map((p) => el("ul", { class: "findings" },
      p.findings.length ? p.findings.map((f) => el("li", { class: f.ok ? "good" : "high" }, `${p.pid ? `${p.pid}: ` : ""}${f.text}`)) : el("li", { class: "dim" }, `Process ${p.pid ?? "?"}: nothing to compare.`)))],
    el("p", { class: "dim" }, "Sources: ", SOURCES.map(([name, link], i) => [i ? ", " : "", el("a", { href: link, target: "_blank", rel: "noopener noreferrer" }, name)])));
}

function timeline(data) {
  const zero = data.alert.ts;
  const events = [];
  for (const n of data.nodes) {
    if (n.seen_start) events.push({ ts: n.start, kind: "start", text: `${n.above ? `${n.above.name} started ` : "Started "}${n.name}`, sub: n.command_line, node: n });
    if (n.end) events.push({ ts: n.end, kind: "end", text: `${n.name} ended`, node: n });
    if (n.alerts.length || n === data.main) for (const d of n.doings.latest) events.push({ ts: d.ts, kind: "doing", text: `${n.name}: ${DOING[d.kind].toLowerCase()} ${d.what}`, node: n });
  }
  for (const a of [data.alert, ...data.related]) events.push({ ts: a.ts, kind: "alert", text: a.body.title, level: a.body.kind === "incident" ? "critical" : a.body.level, alert: a });
  // An alert belongs after whatever set it off in the same instant.
  events.sort((a, b) => a.ts - b.ts || (a.kind === "alert") - (b.kind === "alert"));
  const middle = events.findIndex((e) => e.alert?.id === data.alert.id);
  const from = Math.max(0, middle - 60);
  return { zero, events: events.slice(from, from + 150), left: events.length - Math.min(events.length - from, 150) };
}

// --- the page

async function alertPage(view) {
  const id = Number(location.hash.split("/")[1]);
  let data = null;
  let shape = "";
  let chosen = null;
  let mode = "alert";
  let moreTime = false;
  const opened = new Set();
  const parts = Object.fromEntries(["head", "respond", "steps", "tree", "side", "why", "time", "rule", "history"].map((name) => [name, el("div", { class: `part ${name}` })]));
  const note = el("textarea", { maxlength: 2000, "aria-label": "Note", placeholder: "What you found, and why you closed it" });
  const alsoSimilar = el("input", { type: "checkbox" });

  const page = {
    canAct: false,
    reload: async () => { await load(); hurryWhile(() => data.actions.some((a) => WAITING.includes(a.state)), load); },
    open: (group) => { opened.add(group.key); chosen = group.group[0].key; drawProcesses(false); },
  };

  const set = (state, label, main) => el("button", {
    class: main ? "main" : null,
    onclick: run(async () => {
      await api(`/api/alerts/${id}`, { state, note: note.value, similar: alsoSimilar.checked });
      if (state === data.alert.state || state === "open") await load(true);
      else location.hash = "alerts";
    }),
  }, label);

  const drawHead = () => {
    const { alert, machine, main } = data;
    const b = alert.body;
    const ids = (b.tags ?? []).map(technique).filter(Boolean);
    const state = { open: "Open", resolved: "Resolved", false_alarm: "False alarm", quiet: "Recorded only" }[alert.state];
    parts.head.replaceChildren(
      el("div", { class: "crumbs" }, el("a", { href: "#alerts" }, "← All alerts"), el("span", { class: "dim" }, `Alert ${alert.id}`)),
      el("div", { class: "title" }, levelLabel(b), el("h1", {}, b.title ?? "Untitled"), el("span", { class: "mode" }, state)),
      el("p", { class: "lead" }, sentence(data, main)),
      el("div", { class: "strip" },
        facts(["Machine", [alert.machine, machine?.status?.isolated && el("b", { class: "high" }, " isolated")]], ["When", [time(alert.ts), el("span", { class: "dim" }, ` ${ago(alert.ts, data.now)}`)]],
          ["Program", main?.name || (b.image && fileName(b.image))], ["Account", main?.user], ["Technique", ids.length > 0 && el("span", { class: "tags" }, ids)])));
  };

  const drawRespond = () => {
    const { alert, machine, main } = data;
    const reason = cannotAct(machine, data.now);
    const blocked = !machine || machine.status?.responds !== true;
    page.canAct = !blocked;
    const isolated = machine?.status?.isolated === true;
    const mine = withRestored(data.actions).filter((a) => (a.alert === id || ["isolate", "release"].includes(a.kind)) && a.kind !== "fingerprint").slice(0, 4);
    const usable = main && main.pid > 4;
    parts.respond.replaceChildren(el("section", { class: "panel" },
      el("div", { class: "headed" }, el("h2", {}, "Respond"), el("span", { class: "dim" }, "Nothing happens until you confirm it.")),
      el("div", { class: "actions" },
        el("button", { disabled: blocked || !usable || Boolean(main.end), title: main?.end ? "It has already ended." : "", onclick: () => orderStop(alert, main, page.reload) }, main ? `Stop ${main.name}…` : "Stop program…"),
        el("button", { disabled: blocked || !usable || Boolean(main.end), title: main?.end ? "It has already ended." : "It stops working but stays in memory. You can let it go on.", onclick: () => orderFreeze(alert, main, page.reload) }, "Freeze it…"),
        el("button", { disabled: blocked || !main?.image?.includes("\\"), onclick: () => orderQuarantine(alert, main.image, main, page.reload) }, "Quarantine its file…"),
        el("button", { disabled: blocked, class: isolated ? "main" : null, onclick: () => orderIsolation(machine, isolated, id, page.reload) }, isolated ? "Reconnect the machine…" : "Isolate the machine…"),
        el("button", {
          disabled: blocked || !machine?.status?.kernel || !main?.image?.includes("\\"),
          title: machine?.status?.kernel ? "It cannot start any more, whatever its name." : "Only in kernel mode. This machine runs in user mode.",
          onclick: () => orderBlock(alert, main.image, page.reload),
        }, "Block the program…"),
        machine && !blocked && el("a", { class: "aside", href: `#remote/${machine.id}` }, "Look around with commands")),
      reason && el("p", { class: "note" }, reason),
      mine.length > 0 && el("div", { class: "cards" }, mine.map((a) => actionLine(a, data.now, page.reload)))));
  };

  const drawSteps = () => {
    const s = data.seen;
    const often = s.rule.alerts > 1 ? `This rule raised ${s.rule.alerts.toLocaleString()} alerts on ${s.rule.machines} machine${s.rule.machines === 1 ? "" : "s"} since ${new Date(s.rule.first).toLocaleDateString()}.` : "This is the first alert from this rule on any machine.";
    parts.steps.replaceChildren(el("section", { class: "panel" },
      el("h2", {}, "What to check"),
      el("ul", { class: "steps" }, nextSteps(data, data.main).map((t) => el("li", {}, t))),
      el("p", { class: "dim" }, often)));
  };

  const drawProcesses = (animate) => {
    const { nodes, main } = data;
    if (!nodes.length) {
      parts.tree.replaceChildren(el("section", { class: "panel" }, el("h2", {}, "Processes"), el("p", { class: "dim" }, "This alert comes from a Windows log record. No process is known for it.")));
      parts.side.replaceChildren();
      return;
    }
    const path = new Set();
    for (let n = main; n; n = n.above) path.add(n.key);
    const tab = (name, text) => el("button", { type: "button", "aria-pressed": String(mode === name), onclick: () => { mode = name; chosen = null; drawProcesses(true); } }, text);
    const scroller = el("div", { class: "scroller" });
    if (mode === "alert") {
      const shown = grouped(nodes, opened);
      const pickable = shown.find((n) => n.key === chosen) ?? main;
      chosen = pickable.key;
      const items = shown.map((n) => ({
        ...n, above: n.above?.key ?? null, source: n,
        classes: [n.alerts.length && `bad ${n.level}`, n.end && "ended", n.group && "group", !n.group && n.findings.some((f) => !f.ok) && "odd"].filter(Boolean),
      }));
      scroller.append(drawTree(items, {
        animate, chosen, hot: path, label: "Processes of this alert",
        pick: (n) => { chosen = n.key; drawProcesses(false); },
        box: (n) => n.group
          ? [el("b", {}, `${n.group.length} × ${n.name}`), el("small", {}, "nothing suspicious")]
          : [el("b", {}, n.name, n.findings.some((f) => !f.ok) && el("i", { class: "warn", title: "Unusual, select it to see why" }, "!")),
            el("small", {}, [n.pid && `${n.pid}`, n.user && n.user.split("\\").pop(), n.end && "ended"].filter(Boolean).join(" · ") || "unknown"),
            n.alerts.length > 0 && el("em", { title: `${n.alerts.length} alerts` }, n.alerts.length)],
      }));
      parts.side.replaceChildren(processPanel(pickable, data, page));
    } else {
      const seen = (n) => nodes.filter((p) => p.name.toLowerCase() === n.name.toLowerCase());
      const others = nodes.filter((p) => !BY_NAME.has(p.name.toLowerCase()));
      const pickable = NORMAL.find((n) => n.name === chosen) ?? NORMAL.find((n) => seen(n).includes(main)) ?? [...NORMAL].reverse().find((n) => seen(n).length) ?? NORMAL[0];
      chosen = pickable.name;
      const items = NORMAL.map((n, i) => {
        const here = seen(n);
        return { ...n, key: n.name, above: n.by, start: i, here, classes: [here.length ? "here" : "away", here.some((p) => p.findings.some((f) => !f.ok)) && "odd", n.group && "group"].filter(Boolean) };
      });
      scroller.append(drawTree(items, {
        animate, chosen, label: "How Windows normally starts its programs",
        pick: (n) => { chosen = n.name; drawProcesses(false); },
        box: (n) => [el("b", {}, n.name, n.classes.includes("odd") && el("i", { class: "warn" }, "!")),
          el("small", {}, n.here.length ? `${n.here.length} in this alert` : n.group ? (others.length ? `${others.length} others in this alert` : "any") : n.gone ? "parent has ended" : n.count.split(/[.,]/)[0])],
      }));
      parts.side.replaceChildren(normalPanel(pickable, seen(pickable)));
    }
    const before = parts.tree.querySelector(".scroller");
    const place = before && !animate ? [before.scrollLeft, before.scrollTop] : null;
    parts.tree.replaceChildren(el("section", { class: "panel" },
      el("div", { class: "headed" }, el("h2", {}, "Processes"),
        el("div", { class: "modes" }, tab("alert", "This alert"), tab("normal", "Normal Windows")),
        el("button", { class: "plain small", type: "button", onclick: () => drawProcesses(true) }, "Replay")),
      scroller,
      el("p", { class: "dim legend" }, mode === "alert"
        ? ["Parents are above, what they started is below. The coloured line leads to this alert. ", data.story?.hidden > 0 && `${data.story.hidden} further processes are left out.`, nodes[0].bare && "The sensor that sent this alert knew only these ancestors."]
        : "How Windows 10 and 11 normally look. Highlighted programs are part of this alert.")));
    if (place) [scroller.scrollLeft, scroller.scrollTop] = place;
    else requestAnimationFrame(() => reveal(scroller));
  };

  const drawTime = () => {
    const { zero, events, left } = timeline(data);
    const shown = moreTime ? events : events.filter((e) => e.kind !== "end" || e.node === data.main).slice(-1000);
    const list = shown.map((e) => el("li", { class: [e.kind, e.level, e.alert?.id === id && "this"].filter(Boolean).join(" ") },
      el("time", { title: time(e.ts) }, exact(e.ts), el("span", { class: "dim" }, since(e.ts, zero))),
      el("div", {},
        e.alert && e.alert.id !== id ? el("a", { href: `#alert/${e.alert.id}` }, e.text) : e.node ? el("button", { class: "plain link", onclick: () => { mode = "alert"; chosen = e.node.key; drawProcesses(false); reveal(parts.tree.querySelector(".scroller")); } }, e.text) : e.text,
        e.sub && el("div", { class: "sub" }, e.sub))));
    parts.time.replaceChildren(el("section", { class: "panel" },
      el("div", { class: "headed" }, el("h2", {}, "Timeline"), el("label", { class: "check" }, (() => { const box = el("input", { type: "checkbox", checked: moreTime, onchange: () => { moreTime = box.checked; drawTime(); } }); return box; })(), "Also when processes ended")),
      el("ol", { class: "timeline" }, list),
      left > 0 && el("p", { class: "dim" }, `${left} events further away are left out.`)));
  };

  const drawRule = () => {
    const b = data.alert.body;
    const r = data.rule ?? {};
    const texts = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]).filter((t) => typeof t === "string" && !/^(unknown|unlikely|none)\.?$/i.test(t.trim()));
    const links = texts(r.references).filter((l) => /^https?:\/\//.test(l));
    parts.why.replaceChildren(el("section", { class: "panel" },
      el("h2", {}, b.kind === "incident" ? "What added up" : "Why it fired"),
      b.why?.length ? el("ul", { class: "why" }, b.why.map((w) => el("li", {}, w))) : el("p", { class: "dim" }, "The sensor gave no details."),
      b.record?.length > 0 && [el("h3", {}, "Log record"), el("pre", {}, b.record.join("\n"))],
      b.command_line && !data.nodes.length && commandBlock(b.command_line)));
    parts.rule.replaceChildren(el("section", { class: "panel" },
      el("div", { class: "headed" }, el("h2", {}, "About the rule"), b.kind !== "incident" && el("a", { href: "#rules", onclick: (event) => { event.preventDefault(); openRule(b.rule_id); } }, "Open the rule")),
      b.kind === "incident"
        ? el("p", {}, "PIDboss adds up the alerts of one family of processes. Each attack technique counts once: medium 30 points, high 60, critical 100. At 100 points it becomes an incident.")
        : [r.description && el("p", {}, r.description),
          texts(r.falsepositives).length > 0 && [el("h3", {}, "Known harmless causes"), el("ul", {}, texts(r.falsepositives).map((t) => el("li", {}, t)))],
          links.length > 0 && [el("h3", {}, "Read more"), el("ul", { class: "links" }, links.slice(0, 6).map((l) => el("li", {}, el("a", { href: l, target: "_blank", rel: "noopener noreferrer" }, l.replace(/^https?:\/\/(www\.)?/, "")))))],
          el("p", { class: "dim" }, [b.author && `By ${b.author}`, b.rule_id].filter(Boolean).join(" · "))]));
  };

  const drawHistory = () => {
    const { alert, similar } = data;
    const b = alert.body;
    parts.history.replaceChildren(el("section", { class: "panel" },
      el("h2", {}, "Decide"),
      alert.state === "quiet"
        ? el("p", { class: "note" }, "Only recorded, because the rule is set to “watch only” or off.")
        : [note, similar > 0 && el("label", { class: "check" }, alsoSimilar, `Also the ${similar} other ${alert.state === "open" ? "open " : ""}alerts of this rule from the same program`)],
      el("div", { class: "actions" },
        alert.state === "open" && [set("resolved", "Resolve", true), set("false_alarm", "False alarm"), set("open", "Save note")],
        ["resolved", "false_alarm"].includes(alert.state) && [set("open", "Reopen", true), set(alert.state, "Save note")],
        b.kind !== "incident" && el("button", { onclick: run(() => exceptionEditor({ rule: b.rule_id, title: b.title, alert: b }, load)) }, "Ignore from now on…"),
        b.kind !== "incident" && (b.image || b.why?.length > 0) && el("a", { class: "aside", href: `#rules/new/alert/${id}`, title: "Opens the rule maker with what this alert says." }, "Make a rule from this"),
        el("button", { class: "plain", onclick: () => dialog(el("div", { class: "headed" }, el("h1", {}, "Everything the sensor sent"), copyButton(JSON.stringify(b, null, 2))), el("pre", { class: "tall" }, JSON.stringify(b, null, 2)), el("div", { class: "actions" }, el("button", { onclick: () => $("dialog").close() }, "Close"))) }, "Raw data")),
      b.kind === "incident" && el("p", { class: "dim" }, "To keep harmless incidents away, make exceptions for the alerts in it.")));
  };

  const load = async (fresh) => {
    const answer = await api(`/api/alerts/${id}`);
    const { now, machine, ...rest } = answer;
    // The page is left alone while nothing changed, so nothing moves under the mouse.
    const look = JSON.stringify([rest, machine && [machine.status?.isolated, machine.status?.responds, now - machine.last_seen < ONLINE_MS]]);
    const first = !data;
    if (look === shape && !fresh) return;
    shape = look;
    data = { ...answer, actions: withRestored(answer.actions), ...processesOf(answer) };
    if (first || fresh) note.value = data.alert.note;
    // First, because the other parts ask it whether orders are possible.
    drawRespond();
    drawHead();
    drawSteps();
    drawProcesses(first);
    drawRule();
    drawTime();
    drawHistory();
  };
  await load();
  document.title = `${data.alert.body.title ?? "Alert"} · PIDboss`;
  view.classList.add("wide");
  view.replaceChildren(parts.head,
    el("div", { class: "two" }, parts.respond, parts.steps),
    el("div", { class: "processes" }, parts.tree, parts.side),
    el("div", { class: "two" }, parts.time, el("div", { class: "part" }, parts.why, parts.rule, parts.history)));
  requestAnimationFrame(() => { const s = parts.tree.querySelector(".scroller"); if (s) reveal(s); });
  if (data.actions.some((a) => WAITING.includes(a.state))) page.reload();
  return () => load();
}

// --- everything that was done, on all machines

async function responseView(view) {
  const list = el("div", { class: "cards" });
  let shape = "";
  const load = async () => {
    const [actions, { machines, now }] = await Promise.all([api("/api/actions"), api("/api/overview")]);
    const look = JSON.stringify([actions, machines.map((m) => m.status?.isolated), Math.floor(now / 60_000)]);
    if (look === shape) return;
    shape = look;
    const reload = async () => { await load(); hurryWhile(() => actions.some((a) => WAITING.includes(a.state)), load); };
    const cut = machines.filter((m) => m.status?.isolated);
    list.replaceChildren(...[
      ...cut.map((m) => el("div", { class: "card line" }, el("div", { class: "grow" }, el("strong", {}, m.name), " is isolated from the network."), el("button", { class: "main", onclick: () => orderIsolation(m, true, null, reload) }, "Reconnect…"))),
      ...withRestored(actions).map((a) => actionLine(a, now, reload, true)),
    ]);
    if (!list.children.length) list.append(el("p", { class: "empty list" }, "Nothing was done yet. Open an alert to stop or freeze a program, quarantine a file or isolate a machine."));
  };
  await load();
  view.replaceChildren(el("h1", {}, "Response"), el("p", { class: "dim" }, "Everything that was done to machines from here, latest first."), list);
  return load;
}
