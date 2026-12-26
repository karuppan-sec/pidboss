"use strict";

// Alerts quote names and commands that attackers choose. Everything reaches the
// page as text through el(), never as HTML.

const LEVELS = ["informational", "low", "medium", "high", "critical"];
const ONLINE_MS = 90_000;
const REFRESH_MS = 5_000;

const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (value === true) node.setAttribute(name, "");
    else if (value !== false && value != null) node.setAttribute(name, value);
  }
  node.append(...children.flat(Infinity).filter((c) => c != null && c !== false));
  return node;
}

class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST",
    headers: { "content-type": "application/json", "x-edr": "1" },
    body: JSON.stringify(body),
  };
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new ApiError("The server cannot be reached.", 0);
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new ApiError(data.error ?? "Something went wrong.", response.status);
  return data;
}

// --- small helpers

const fileName = (path) => path.split("\\").pop();
const time = (ms) => new Date(ms).toLocaleString();

function ago(ms, now) {
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return time(ms);
}

function levelLabel(alert) {
  const incident = alert.kind === "incident";
  const level = LEVELS.includes(alert.level) ? alert.level : "informational";
  const label = incident ? "Incident" : level === "informational" ? "Info" : level;
  return el("span", { class: `level ${level}` }, label);
}

function dialog(...content) {
  const box = $("dialog");
  box.replaceChildren(...content);
  if (!box.open) box.showModal();
}

function showError(error) {
  if (error.status === 401) return start();
  dialog(
    el("p", {}, error.message),
    el("div", { class: "actions" }, el("button", { onclick: () => $("dialog").close() }, "Close")),
  );
}

const run = (work) => () => work().catch(showError);

// --- signing in

function gate(title, text, fields, submit, button) {
  const message = el("p", { class: "error", role: "alert" });
  const inputs = fields.map((f) => el("input", { ...f.input, required: true }));
  const send = el("button", { class: "main" }, button);
  const form = el(
    "form",
    {
      onsubmit: async (event) => {
        event.preventDefault();
        send.disabled = true;
        message.textContent = "";
        try {
          await submit(...inputs.map((i) => i.value));
          await start();
        } catch (error) {
          message.textContent = error.message;
        }
        send.disabled = false;
      },
    },
    fields.map((f, i) => el("label", {}, f.label, inputs[i])),
    send,
    message,
  );
  $("gate").replaceChildren(el("h1", {}, title), text && el("p", { class: "dim" }, text), form);
  $("gate").hidden = false;
  $("portal").hidden = true;
  inputs[0].focus();
}

async function start() {
  const state = await api("/api/state");
  if (state.setup) {
    gate(
      "Set up the portal",
      "The setup code is in the file \"setup-code\" in the server's data folder.",
      [
        { label: "Setup code", input: { autocomplete: "off", spellcheck: "false" } },
        { label: "New password, at least 12 characters", input: { type: "password", minlength: 12, autocomplete: "new-password" } },
      ],
      (code, password) => api("/api/setup", { code, password }),
      "Set password",
    );
  } else if (!state.signed_in) {
    gate(
      "Sign in",
      null,
      [{ label: "Password", input: { type: "password", autocomplete: "current-password" } }],
      (password) => api("/api/login", { password }),
      "Sign in",
    );
  } else {
    $("gate").hidden = true;
    $("gate").replaceChildren();
    $("portal").hidden = false;
    await show();
  }
}

// --- alerts

const filter = { state: "open", kind: "", level: "", machine: "", search: "", rule: "", program: "" };
let selected = null;

function query(filter) {
  const used = Object.entries(filter).filter(([name, value]) => name !== "title" && value !== "" && value != null);
  return "/api/alerts?" + new URLSearchParams(used);
}

function row(alert, now, onclick) {
  const body = alert.body;
  const program = body.image ? fileName(body.image) : "";
  return el(
    "button",
    { class: "row", "aria-pressed": String(selected === alert.id), onclick },
    levelLabel(body),
    el("span", {}, body.title ?? "Untitled"),
    el("span", { class: "dim", title: time(alert.ts) }, ago(alert.ts, now)),
    el("span", { class: "sub" }, [alert.machine, program, body.command_line || body.record?.slice(0, 2).join(", ")].filter(Boolean).join(" · ")),
  );
}

function technique(tag) {
  const id = /^attack\.(t\d{4})(?:\.(\d{3}))?$/i.exec(tag);
  if (!id) return null;
  const path = id[2] ? `${id[1].toUpperCase()}/${id[2]}` : id[1].toUpperCase();
  const link = `https://attack.mitre.org/techniques/${path}/`;
  return el("a", { href: link, target: "_blank", rel: "noopener noreferrer" }, path.replace("/", "."));
}

// Every alert from the same process tree, oldest first.
async function related(alert) {
  if (!alert.body.tree) return [];
  const all = await api(query({ machine: alert.machine_id, tree: alert.body.tree }));
  return all.filter((a) => a.id !== alert.id && a.body.kind !== "incident").sort((a, b) => a.ts - b.ts || a.id - b.id);
}

function detail(alert, others, twins, open, close, changed) {
  const b = alert.body;
  const note = el("textarea", { maxlength: 2000, "aria-label": "Note" });
  note.value = alert.note;
  const all = el("input", { type: "checkbox" });
  const set = (state, label, main) =>
    el("button", {
      class: main ? "main" : null,
      onclick: run(async () => {
        await api(`/api/alerts/${alert.id}`, { state, note: note.value, similar: all.checked });
        await changed();
      }),
    }, label);
  const techniques = (b.tags ?? []).map(technique).filter(Boolean);
  const section = (title, content) => [el("h2", {}, title), content];
  return el(
    "section",
    { class: "detail", "aria-label": "Alert details" },
    levelLabel(b),
    el("h1", {}, b.title ?? "Untitled"),
    el("p", { class: "dim" }, `${alert.machine} · ${time(alert.ts)}${b.pid ? ` · process ${b.pid}` : ""}`),
    b.lineage?.length > 0 && section(
      "What started what",
      el("ol", { class: "tree" }, b.lineage.map((path) => el("li", { title: path }, fileName(path), " ", el("span", {}, path)))),
    ),
    others.length > 0 && section(
      `Alerts from the same process tree (${others.length})`,
      el("div", { class: "list" }, others.map((a) => row(a, Date.now(), () => open(a)))),
    ),
    b.command_line && section("Command", el("pre", {}, b.command_line)),
    b.why?.length > 0 && section("Why", el("pre", {}, b.why.join("\n"))),
    b.record?.length > 0 && section("Log record", el("pre", {}, b.record.join("\n"))),
    techniques.length > 0 && section("Attack technique", el("div", { class: "tags" }, techniques)),
    section("Rule", el("div", { class: "dim" },
      b.kind !== "incident" && el("a", { href: "#rules", onclick: (event) => { event.preventDefault(); openRule(b.rule_id); } }, "Open the rule"),
      ` ${[b.rule_id, b.author && `by ${b.author}`].filter(Boolean).join(", ")}`)),
    alert.state === "quiet"
      ? el("p", { class: "note" }, "Only recorded, because the rule is set to “watch only” or off.")
      : section("Note", note),
    twins > 0 && alert.state !== "quiet" && el("label", { class: "check" }, all,
      `Also the ${twins} other ${alert.state === "open" ? "open " : ""}alerts of this rule from the same program`),
    el(
      "div",
      { class: "actions" },
      alert.state === "open" && [set("resolved", "Resolve", true), set("false_alarm", "False alarm")],
      ["resolved", "false_alarm"].includes(alert.state) && [set("open", "Reopen", true), set(alert.state, "Save note")],
      b.kind !== "incident" && el("button", {
        onclick: run(() => exceptionEditor({ rule: b.rule_id, title: b.title, alert: b }, changed)),
      }, "Ignore from now on…"),
      el("button", { class: "plain", onclick: close }, "Close"),
    ),
    b.kind === "incident" && el("p", { class: "dim" }, "To keep harmless incidents away, make exceptions for the alerts listed above."),
  );
}

function select(label, name, choices, redraw) {
  const box = el("select", { onchange: () => { filter[name] = box.value; redraw(); } },
    choices.map(([value, text]) => el("option", { value }, text)));
  box.value = filter[name];
  return el("label", {}, label, box);
}

async function alertsView(view) {
  const { machines } = await api("/api/overview");
  const holder = el("div", { class: "split" });
  let shown = [];
  let more = false;
  let chosen = null;
  let others = [];
  let twins = 0;

  const draw = () => {
    const now = Date.now();
    const rows = shown.map((a) => row(a, now, run(() => pick(a))));
    if (more) rows.push(el("button", { class: "row", onclick: run(() => load(shown.at(-1).id)) }, el("span"), "Show older"));
    if (!rows.length) rows.push(el("p", { class: "empty" }, "No alerts match."));
    const top = holder.querySelector(".detail")?.scrollTop ?? 0;
    holder.classList.toggle("open", Boolean(chosen));
    holder.replaceChildren(...[el("div", { class: "list" }, rows), chosen && detail(chosen, others, twins, (a) => pick(a).catch(showError), () => pick(null), () => load())].filter(Boolean));
    if (chosen && holder.dataset.alert === String(chosen.id)) holder.querySelector(".detail").scrollTop = top;
    holder.dataset.alert = chosen?.id ?? "";
  };
  const pick = async (alert) => {
    [others, twins] = alert ? await Promise.all([related(alert), api(`/api/alerts/${alert.id}/similar`).then((s) => s.count)]) : [[], 0];
    chosen = alert;
    selected = alert?.id ?? null;
    draw();
  };
  const load = async (before) => {
    const page = await api(query({ ...filter, before }));
    more = page.length === 200;
    shown = before ? [...shown, ...page] : page;
    if (before) return draw();
    // An alert that was just closed leaves the open list, and the panel with it.
    await pick(shown.find((a) => a.id === selected) ?? null);
  };
  const reload = run(() => { selected = null; return load(); });

  let typing;
  const search = el("input", {
    type: "search",
    placeholder: "Program, command, rule…",
    oninput: () => {
      clearTimeout(typing);
      typing = setTimeout(() => { filter.search = search.value; reload(); }, 300);
    },
  });
  search.value = filter.search;
  const only = el("div", { class: "bar" });
  if (filter.rule) {
    only.append(
      el("span", { class: "grow" }, "Only “", el("strong", {}, filter.title ?? filter.rule), `”${filter.program ? ` from ${fileName(filter.program)}` : ""}`),
      el("button", { onclick: () => { Object.assign(filter, { rule: "", program: "" }); only.remove(); reload(); } }, "Show all alerts"));
  }
  view.replaceChildren(
    ...(filter.rule ? [only] : []),
    el("div", { class: "bar" },
      select("Status", "state", [["open", "Open"], ["resolved", "Resolved"], ["false_alarm", "False alarm"], ["quiet", "Recorded only"], ["", "All"]], reload),
      select("Show", "kind", [["", "Everything"], ["incident", "Incidents"], ["rule", "Rule alerts"], ["behavior", "Behavior alerts"]], reload),
      select("Level", "level", [["", "Any"], ["2", "Medium and up"], ["3", "High and up"], ["4", "Critical"]], reload),
      select("Machine", "machine", [["", "All"], ...machines.map((m) => [String(m.id), m.name])], reload),
      el("label", { class: "grow" }, "Search", search)),
    holder,
  );
  await load();
  // Leave the list alone while someone reads, writes a note or pages back.
  return async () => {
    if (selected === null && shown.length <= 200) await load();
  };
}

// --- overview

async function overviewView(view) {
  const draw = async () => {
    const [state, suggested, incidents, alerts] = await Promise.all([
      api("/api/overview"),
      api("/api/suggestions"),
      api(query({ state: "open", kind: "incident" })),
      api(query({ state: "open", level: 3 })),
    ]);
    const online = state.machines.filter((m) => state.now - m.last_seen < ONLINE_MS).length;
    const open = (preset) => () => { Object.assign(filter, { state: "open", kind: "", level: "", machine: "", search: "", rule: "", program: "" }, preset); selected = null; };
    const tile = (count, text, preset, colour) =>
      el("a", { class: "tile", href: "#alerts", onclick: open(preset) }, el("b", { class: count > 0 ? colour : null }, count), text);
    const go = (alert) => () => { open(alert.body.kind === "incident" ? { kind: "incident" } : { level: "3" })(); selected = alert.id; location.hash = "alerts"; };
    const list = (items, none) =>
      el("div", { class: "list" }, items.length ? items.slice(0, 8).map((a) => row(a, state.now, go(a))) : el("p", { class: "empty" }, none));
    view.replaceChildren(
      el("div", { class: "tiles" },
        tile(state.incidents, "Open incidents", { kind: "incident" }, "critical"),
        tile(state.levels[4], "Critical alerts", { level: "4" }, "critical"),
        tile(state.levels[3], "High alerts", { level: "3" }, "high"),
        tile(state.levels[2], "Medium alerts", { level: "2" }, "medium"),
        suggested.length > 0 && el("a", { class: "tile", href: "#rules/suggestions" }, el("b", {}, suggested.length), "Suggestions for your rules"),
        el("a", { class: "tile", href: "#machines" }, el("b", {}, `${online} of ${state.machines.length}`), "Machines online")),
      el("h2", {}, "Open incidents"),
      list(incidents, "No open incidents."),
      el("h2", {}, "Latest serious alerts"),
      list(alerts.filter((a) => a.body.kind !== "incident"), "No open alerts at high or critical level."),
    );
  };
  await draw();
  return draw;
}

// --- machines

async function addMachine() {
  const { code } = await api("/api/enrollment", {});
  const command = `.\\edr.exe enroll ${code}`;
  const copy = el("button", {
    class: "main",
    onclick: async () => {
      // Only pages on this machine or over https may use the clipboard API.
      if (navigator.clipboard) await navigator.clipboard.writeText(command);
      else {
        getSelection().selectAllChildren(text);
        document.execCommand("copy");
      }
      copy.textContent = "Copied";
    },
  }, "Copy command");
  const text = el("pre", {}, command);
  dialog(
    el("h1", {}, "Add a machine"),
    el("p", {}, "On that machine, open PowerShell as administrator in the folder with edr.exe and run this. It works once, within the next hour."),
    text,
    el("p", { class: "dim" }, "After that, \"edr.exe watch\" on that machine reports here."),
    el("div", { class: "actions" }, copy, el("button", { onclick: () => $("dialog").close() }, "Close")),
  );
}

function removeMachine(machine, draw) {
  dialog(
    el("h1", {}, `Remove ${machine.name}?`),
    el("p", {}, "It can no longer report here until you add it again. Its alerts stay."),
    el("div", { class: "actions" },
      el("button", {
        class: "main",
        onclick: run(async () => {
          await api(`/api/machines/${machine.id}/remove`, {});
          $("dialog").close();
          await draw();
        }),
      }, "Remove"),
      el("button", { onclick: () => $("dialog").close() }, "Cancel")),
  );
}

async function machinesView(view) {
  const draw = async () => {
    const { machines, now } = await api("/api/overview");
    const number = (value) => (typeof value === "number" ? value.toLocaleString() : "–");
    const line = (m) => {
      const online = now - m.last_seen < ONLINE_MS;
      const s = m.status ?? {};
      return el("tr", {},
        el("td", {}, el("strong", {}, m.name), el("div", { class: "dim" }, `added ${time(m.enrolled)}`)),
        el("td", {}, el("span", { class: online ? "good" : "high" }, online ? "Online" : "Offline"),
          !online && el("div", { class: "dim" }, `last seen ${ago(m.last_seen, now)}`)),
        el("td", {}, m.open),
        el("td", {}, number(s.rules), typeof s.rules === "number" && el("div", { class: m.current ? "good" : "dim" },
          m.current ? "up to date" : s.policy ? "updating" : m.current === false ? "its own copy" : "")),
        el("td", {}, typeof s.cpu_percent === "number" ? `${s.cpu_percent.toFixed(1)}% of one core` : "–"),
        el("td", {}, el("span", { class: s.missed > 0 ? "high" : null }, number(s.missed))),
        el("td", {}, el("button", { class: "plain", onclick: () => removeMachine(m, draw) }, "Remove")));
    };
    view.replaceChildren(
      el("div", { class: "bar" }, el("h1", { class: "grow" }, "Machines"), el("button", { class: "main", onclick: run(addMachine) }, "Add a machine")),
      el("div", { class: "list scroll" },
        machines.length
          ? el("table", {},
            el("thead", {}, el("tr", {}, ["Name", "State", "Open alerts", "Rules", "Load", "Missed events", ""].map((h) => el("th", { scope: "col" }, h)))),
            el("tbody", {}, machines.map(line)))
          : el("p", { class: "empty" }, "No machines yet. Add the first one to start receiving alerts.")),
    );
  };
  await draw();
  return draw;
}

// --- moving between sections

const views = { overview: overviewView, alerts: alertsView, rules: rulesView, machines: machinesView };
let refresh = async () => {};
let turn = 0;

async function show() {
  const mine = ++turn;
  const wanted = location.hash.slice(1).split("/")[0];
  const name = wanted in views ? wanted : "overview";
  for (const link of document.querySelectorAll("header nav a")) {
    if (link.hash === `#${name}`) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  const view = el("div");
  refresh = async () => {};
  const update = await views[name](view);
  if (mine !== turn) return;
  $("view").replaceChildren(view);
  refresh = update;
}

window.addEventListener("hashchange", run(show));
$("logout").addEventListener("click", run(async () => { await api("/api/logout", {}); await start(); }));

setInterval(async () => {
  if ($("portal").hidden || document.hidden) return;
  try {
    await refresh();
    $("connection").textContent = "";
  } catch (error) {
    if (error.status === 401) start();
    else $("connection").textContent = error.message;
  }
}, REFRESH_MS);

start().catch(showError);
