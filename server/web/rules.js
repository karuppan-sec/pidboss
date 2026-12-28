"use strict";

// Rule management: which rules run, exceptions, dismissed alerts, history.
// Uses the helpers in app.js, which starts the page once both have loaded.

const MODES = { on: "On", quiet: "Watch only", off: "Off" };
const MODE_HELP = {
  on: "Matches raise an alert.",
  quiet: "Matches are recorded under the rule, without an alert. Good for trying a rule out.",
  off: "Machines no longer check for this.",
};
const FIELDS = { program: "Program", command: "Command line", parent: "Started by", ancestor: "Any program above it", detail: "Reason or log record" };
const HOWS = { is: "is", starts: "starts with", ends: "ends with", contains: "contains" };
const TABS = { list: "Rulesets", suggestions: "Suggestions", exceptions: "Exceptions", dismissed: "Dismissed alerts", history: "History" };
// Ways to look at the same rules, and the page that makes new ones.
const VIEWS = { list: "List", matrix: "ATT&CK matrix" };
const SOURCES_SHOWN = { Ours: ["pidboss", "PIDboss"], "Your own": ["own", "Your own"], SigmaHQ: ["sigmahq", "SigmaHQ"], Splunk: ["splunk", "Splunk"], Microsoft: ["microsoft", "Microsoft"] };
const SHOWN = 150;
// Longer commands tend to hold parts that differ each time.
const SAME_COMMAND = 300;

const ruleFilter = { mode: "", level: "", source: "", fired: "", search: "" };
let ruleSelected = null;

const plural = (n, one, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
const capital = (text) => text[0].toUpperCase() + text.slice(1);
const sourceName = (source) => SOURCES_SHOWN[source]?.[1] ?? source;
const sourceBadge = (source) => el("span", { class: `source ${SOURCES_SHOWN[source]?.[0] ?? ""}` }, sourceName(source));
const programName = (path) => (path ? fileName(path) : "a log record");

function openRule(id) {
  ruleSelected = id;
  Object.assign(ruleFilter, { mode: "", level: "", source: "", fired: "", search: "" });
  if (location.hash === "#rules") show().catch(showError);
  else location.hash = "rules";
}

function choice(value, choices, onchange, label) {
  const box = el("select", { "aria-label": label, onchange: () => onchange(box.value) },
    Object.entries(choices).map(([v, text]) => el("option", { value: v }, text)));
  box.value = value;
  return box;
}

const when = (c) => `${FIELDS[c.field] ?? c.field} ${HOWS[c.how] ?? c.how} ${c.value}`;

// --- deciding about rules

function decide(rules, mode, done) {
  const many = rules.length > 1;
  const note = el("input", { maxlength: 500, placeholder: "Why? (optional, shown in the history)" });
  const verb = { on: "Turn on", quiet: "Only watch with", off: "Turn off" }[mode];
  const loud = mode === "on" && rules.some((r) => r.why_off);
  dialog(
    el("h1", {}, many ? `${verb} ${plural(rules.length, "rule")}?` : `${verb} “${rules[0].title}”?`),
    el("p", {}, `${MODE_HELP[mode]} Machines follow within about 30 seconds.`),
    loud && el("p", { class: "note" }, many
      ? "Some of these were off for a reason, such as false alarms. “Watch only” shows first how often they would fire here."
      : `It was off because: ${rules[0].why_off}. “Watch only” shows first how often it would fire here.`),
    el("label", {}, "Note", note),
    el("div", { class: "actions" },
      el("button", {
        class: "main",
        onclick: run(async () => {
          await api("/api/rules", { rules: rules.map((r) => r.id), mode, note: note.value });
          $("dialog").close();
          await done();
        }),
      }, many ? `${verb} ${rules.length}` : verb),
      el("button", { onclick: () => $("dialog").close() }, "Cancel")),
  );
}

// --- exceptions

// Starts with what the alert says; the person then narrows or widens it.
async function exceptionEditor({ rule, title, alert, program, existing }, done) {
  const { machines } = await api("/api/overview");
  const image = alert?.image || program || "";
  const conditions = existing ? existing.when.map((c) => ({ ...c })) : image
    ? [{ field: "program", how: "is", value: image }]
    : [{ field: "detail", how: "is", value: alert?.record?.[0] ?? "" }];
  const parent = alert?.lineage?.at(-2);
  if (image && alert?.command_line && alert.command_line.length <= SAME_COMMAND) conditions.push({ field: "command", how: "is", value: alert.command_line });
  else if (image && parent) conditions.push({ field: "parent", how: "is", value: parent });

  let scope = rule ? "this" : "every";
  let machine = existing?.machine ? ` ${existing.machine}` : "";
  // An end that was set stays, unless someone chooses another.
  let days = existing?.expires ? "same" : "";
  const reason = el("input", { maxlength: 500, required: true, placeholder: "For example: our nightly backup" });
  reason.value = existing?.reason ?? "";
  const close = el("input", { type: "checkbox", checked: true });
  const message = el("p", { class: "error", role: "alert" });
  const rows = el("div", { class: "conditions" });
  const effect = el("div", { class: "effect", "aria-live": "polite" });
  const body = () => ({
    rule: scope === "this" ? rule : null,
    machine: machine.trim() ? Number(machine) : null,
    days: days && days !== "same" ? Number(days) : null,
    same_end: days === "same",
    when: conditions,
    reason: reason.value,
    close: close.checked,
    replaces: existing?.id,
  });

  let waiting;
  let turn = 0;
  const preview = async () => {
    const mine = ++turn;
    let found;
    try {
      found = await api("/api/exceptions/preview", body());
    } catch (error) {
      if (mine === turn) effect.replaceChildren(el("p", { class: "dim" }, error.message));
      return;
    }
    if (mine !== turn) return;
    const n = (state) => found.counts[state] ?? 0;
    const real = n("resolved");
    const total = n("open") + n("false_alarm") + real;
    effect.replaceChildren(...[
      el("p", {}, total
        ? `So far this would have hidden ${plural(total, "alert")}: ${n("open")} open, ${n("false_alarm")} dismissed, ${real} resolved.`
        : "So far this would have hidden no alerts."),
      real > 0 && el("p", { class: "note" }, `Careful: you handled ${plural(real, "of these alerts", "of these alerts")} as real. They come first below.`),
      ...found.risks.map((risk) => el("p", { class: "note" }, risk)),
      found.examples.length > 0 && el("ul", { class: "examples" }, found.examples.map((a) =>
        el("li", { title: a.command_line || a.record?.join("\n") },
          `${a.count} × ${a.title} · ${programName(a.image)} · ${a.command_line || a.record?.[0] || ""}`))),
    ].filter(Boolean));
  };
  const changed = () => {
    clearTimeout(waiting);
    waiting = setTimeout(preview, 350);
  };
  const draw = () => {
    rows.replaceChildren(...conditions.map((c, i) => {
      const value = el("input", { "aria-label": "Text", spellcheck: "false", oninput: () => { c.value = value.value; changed(); } });
      value.value = c.value;
      return el("div", { class: "condition" },
        choice(c.field, FIELDS, (v) => { c.field = v; changed(); }, "Part of the alert"),
        choice(c.how, HOWS, (v) => { c.how = v; changed(); }, "Comparison"),
        value,
        el("button", { type: "button", class: "plain", "aria-label": "Remove condition", disabled: conditions.length === 1, onclick: () => { conditions.splice(i, 1); draw(); changed(); } }, "✕"));
    }));
  };
  draw();

  dialog(
    el("form", {
      onsubmit: async (event) => {
        event.preventDefault();
        message.textContent = "";
        try {
          await api("/api/exceptions", body());
          $("dialog").close();
          await done();
        } catch (error) {
          message.textContent = error.message;
        }
      },
    },
    el("h1", {}, existing ? "Change the exception" : "Ignore this from now on"),
    el("p", { class: "dim" }, "Matches stay silent if all of these are true:"),
    rows,
    el("button", { type: "button", class: "start", onclick: () => { conditions.push({ field: "command", how: "contains", value: "" }); draw(); changed(); } }, "Add a condition"),
    el("div", { class: "bar" },
      el("label", { class: "grow" }, "For", choice(scope, { ...(rule ? { this: `Only “${title}”` } : {}), every: "Every rule" }, (v) => { scope = v; changed(); }, "Rules")),
      el("label", {}, "On", choice(machine, Object.fromEntries([["", "All machines"], ...machines.map((m) => [` ${m.id}`, m.name])]), (v) => { machine = v; changed(); }, "Machines")),
      el("label", {}, "Until", choice(days, { ...(existing?.expires ? { same: time(existing.expires) } : {}), "": "Removed", " 7": "7 days from now", " 30": "30 days from now", " 90": "90 days from now" }, (v) => { days = v.trim(); }, "End"))),
    effect,
    el("label", {}, "Why is this harmless?", reason),
    el("label", { class: "check" }, close, "Also close the open alerts it covers"),
    message,
    el("div", { class: "actions" },
      el("button", { class: "main" }, "Save exception"),
      el("button", { type: "button", onclick: () => $("dialog").close() }, "Cancel"))),
  );
  await preview();
}

function removeException(e, done) {
  dialog(
    el("h1", {}, "Remove this exception?"),
    el("p", {}, "Matches raise alerts again. Alerts it already closed stay closed. You can undo this in the history."),
    el("pre", {}, e.when.map(when).join("\n")),
    el("div", { class: "actions" },
      el("button", { class: "main", onclick: run(async () => { await api(`/api/exceptions/${e.id}/remove`, {}); $("dialog").close(); await done(); }) }, "Remove"),
      el("button", { onclick: () => $("dialog").close() }, "Cancel")),
  );
}

function exceptionCard(e, done, machines = {}) {
  const facts = [
    e.machine ? `only on ${machines[e.machine] ?? `machine ${e.machine}`}` : "all machines",
    `added ${time(e.created)}`,
    e.expired ? "has ended" : e.expires ? `ends ${time(e.expires)}` : null,
    e.hits ? `used ${plural(e.hits, "time")}, last ${ago(e.last_hit, Date.now())}` : "not used yet",
  ];
  return el("div", { class: "card" },
    el("strong", {}, e.title ?? (e.rule ? "This rule" : "Every rule")),
    el("div", {}, e.reason),
    el("pre", {}, e.when.map(when).join("\n")),
    el("div", { class: "dim" }, facts.filter(Boolean).join(" · ")),
    (e.risks ?? []).map((risk) => el("p", { class: "note" }, risk)),
    el("div", { class: "actions" },
      el("button", { onclick: run(() => exceptionEditor({ rule: e.rule, title: e.title ?? "this rule", existing: e }, done)) }, "Change"),
      el("button", { onclick: () => removeException(e, done) }, "Remove")));
}

// --- the list and one rule

const levelOf = (rule) => rule.chosen_level ?? rule.level;
const matches = (rule, state) => rule.counts?.[state] ?? 0;
const alertsOf = (rule) => matches(rule, "open") + matches(rule, "resolved") + matches(rule, "false_alarm");

function firedText(rule) {
  const parts = [
    [matches(rule, "open"), "open"],
    [matches(rule, "resolved"), "resolved"],
    [matches(rule, "false_alarm"), "dismissed"],
    [matches(rule, "quiet"), "recorded"],
  ];
  return parts.filter(([n]) => n > 0).map(([n, text]) => `${n >= 200 && text === "recorded" ? "200+" : n} ${text}`).join(", ");
}

function ruleRow(rule, onclick) {
  const about = [rule.unseen && rule.mode !== "off" ? "no machine records this data" : null, rule.exceptions && plural(rule.exceptions, "exception"), firedText(rule), rule.mode === "off" && rule.why_off];
  return el("button", { class: `row ${rule.mode}`, "aria-pressed": String(ruleSelected === rule.id), onclick },
    levelLabel({ level: levelOf(rule) }),
    el("span", { class: "name" }, rule.title),
    el("span", { class: `mode ${rule.mode}` }, MODES[rule.mode]),
    el("span", { class: "sub" }, sourceBadge(rule.source), " ", about.filter(Boolean).join(" · ")));
}

/// How many rules run, as numbers and as a bar. A click shows only those.
function shares(rules, chosen, pick) {
  const n = Object.fromEntries(Object.keys(MODES).map((mode) => [mode, rules.filter((r) => r.mode === mode).length]));
  const bar = document.createElementNS(SVG, "svg");
  for (const [name, value] of Object.entries({ class: "share", viewBox: "0 0 1000 6", preserveAspectRatio: "none", "aria-hidden": "true" })) bar.setAttribute(name, value);
  let x = 0;
  for (const mode of Object.keys(MODES)) {
    const width = (1000 * n[mode]) / Math.max(1, rules.length);
    const part = document.createElementNS(SVG, "rect");
    for (const [name, value] of Object.entries({ class: mode, x, width, height: 6 })) part.setAttribute(name, value);
    x += width;
    bar.append(part);
  }
  const button = (mode) => el("button", { class: `ring ${mode}`, title: MODE_HELP[mode], "aria-pressed": String(chosen === mode), onclick: () => pick(chosen === mode ? "" : mode) },
    el("b", {}, n[mode].toLocaleString()), MODES[mode].toLowerCase());
  return [el("div", { class: "shares", role: "group", "aria-label": "Show only rules that are" }, Object.keys(MODES).map(button)), bar];
}

function ruleDetail(rule, days, close, done) {
  const section = (title, ...content) => [el("h2", {}, title), ...content];
  const levels = Object.fromEntries(LEVELS.map((l) => [l, l === rule.level ? `${capital(l)} (as delivered)` : capital(l)]));
  const list = (value) => [value].flat().filter(Boolean).map(String);
  const harmless = list(rule.falsepositives).filter((f) => !/^(unknown|none)\.?$/i.test(f.trim()));
  const links = list(rule.references).filter((r) => r.startsWith("https://"));
  const techniques = rule.techniques.map((id) => technique(`attack.${id}`));
  const setLevel = run(async () => {
    const level = picker.value;
    await api("/api/rules", { rules: [rule.id], level: level === rule.level ? null : level, note: "" });
    await done();
  });
  const picker = choice(levelOf(rule), levels, setLevel, "Level");
  return el("section", { class: "detail", "aria-label": "Rule details" },
    levelLabel({ level: levelOf(rule) }),
    el("h1", {}, rule.title),
    el("p", { class: "dim" }, sourceBadge(rule.source), ` looks at ${rule.category.replace("service:", "the log ").replaceAll("_", " ")}`),
    el("div", { class: "modes", role: "group", "aria-label": "What the rule does" },
      Object.entries(MODES).map(([mode, text]) =>
        el("button", { class: `ring ${mode}`, "aria-pressed": String(rule.mode === mode), onclick: () => rule.mode !== mode && decide([rule], mode, done) }, text))),
    el("p", { class: "dim" }, MODE_HELP[rule.mode]),
    rule.why_off && el("p", { class: "note" }, `Off as delivered: ${rule.why_off}.`),
    rule.unseen && el("p", { class: "note" }, "None of your machines records what this rule looks at, so it cannot fire. It may need Sysmon or a log that is switched off."),
    el("label", { class: "inline" }, "Level", picker),
    rule.description && section("What it finds", el("p", {}, rule.description)),
    harmless.length > 0 && section("Known harmless causes", el("ul", {}, harmless.map((f) => el("li", {}, f)))),
    section(`Matches in the last ${days} days`,
      rule.groups.length
        ? el("div", { class: "list" }, rule.groups.slice(0, 12).map((g) =>
          el("button", { class: "row", onclick: () => showAlerts({ state: g.state, rule: rule.id, program: g.program }, rule.title) },
            el("span", {}, g.count), el("span", {}, programName(g.program)), el("span", { class: "dim" }, ago(g.last, Date.now())),
            el("span", { class: "sub" }, `${{ open: "open", resolved: "resolved", false_alarm: "dismissed", quiet: "recorded" }[g.state]}${g.program ? ` · ${g.program}` : ""}`))))
        : el("p", { class: "dim" }, "None.")),
    section("Exceptions",
      rule.exceptions.map((e) => exceptionCard(e, done)),
      rule.delivered_exceptions.map((e) => el("div", { class: "card" }, el("div", {}, e.reason), el("div", { class: "dim" }, "delivered with the rules"))),
      el("button", { onclick: run(() => exceptionEditor({ rule: rule.id, title: rule.title, program: rule.groups.find((g) => g.program)?.program }, done)) }, "Add an exception")),
    techniques.length > 0 && section("Attack technique", el("div", { class: "tags" }, techniques),
      rule.placed && el("p", { class: "dim" }, "The author named none, so this is our reading of the rule.")),
    rule.changes.length > 0 && section("Changes", rule.changes.map((c) => el("p", {}, el("span", { class: "dim" }, `${time(c.ts)} · `), changeText(c, rule.id), c.note && ` (${c.note})`))),
    rule.text && section("Rule text", el("pre", {}, rule.text)),
    links.length > 0 && section("Read more", el("ul", {}, links.map((l) => el("li", {}, el("a", { href: l, target: "_blank", rel: "noopener noreferrer" }, l))))),
    section("Source", el("div", { class: "dim" }, [rule.id, rule.author && `by ${rule.author}`, rule.license].filter(Boolean).join(", "))),
    el("div", { class: "actions" },
      rule.source === OWN && el("button", { onclick: () => { location.hash = `rules/edit/${encodeURIComponent(rule.id)}`; } }, "Change this rule…"),
      rule.source === OWN && el("button", { onclick: () => removeOwnRule(rule, done) }, "Remove this rule…"),
      el("button", { class: "plain", onclick: close }, "Close")));
}

function showAlerts(preset, title) {
  Object.assign(filter, { state: "", kind: "", level: "", machine: "", search: "", rule: "", program: "" }, preset);
  filter.title = title;
  location.hash = "alerts";
}

// Every rule, those that did something lately first.
async function loadRules() {
  const { rules, days } = await api("/api/rules");
  const order = (r) => alertsOf(r) * 1e4 + matches(r, "quiet") * 10 + LEVELS.indexOf(levelOf(r));
  rules.sort((a, b) => order(b) - order(a) || a.title.localeCompare(b.title));
  for (const r of rules) r.words = [r.title, r.id, r.category, r.source, ...r.techniques, ...(r.tags ?? [])].join(" ").toLowerCase();
  return { rules, days };
}

const ruleInFull = async (rules, id) =>
  ({ ...await api(`/api/rules/${encodeURIComponent(id)}`), unseen: rules.find((r) => r.id === id)?.unseen });

const bulkButtons = (rules, done) => Object.keys(MODES).map((mode) => {
  const others = rules.filter((r) => r.mode !== mode);
  return others.length > 0 && el("button", { onclick: () => decide(others, mode, done) }, `Set all to “${MODES[mode]}”`);
}).filter(Boolean);

// The list and, beside it, the rule that was picked from it.
function fillSplit(holder, rows, chosen, days, close, done) {
  const top = holder.querySelector(".detail")?.scrollTop ?? 0;
  holder.classList.toggle("open", Boolean(chosen));
  holder.replaceChildren(...[el("div", { class: "list" }, rows), chosen && ruleDetail(chosen, days, close, done)].filter(Boolean));
  if (chosen && holder.dataset.rule === chosen.id) holder.querySelector(".detail").scrollTop = top;
  holder.dataset.rule = chosen?.id ?? "";
}

/// Above every way to look at the rules: which one, and how to add rules.
const viewBar = (current, done) => el("div", { class: "bar" },
  el("nav", { class: "modes", "aria-label": "View" }, Object.entries(VIEWS).map(([name, text]) =>
    el("a", { href: name === "list" ? "#rules" : `#rules/${name}`, "aria-current": name === current ? "page" : null }, text))),
  el("div", { class: "grow" }),
  el("button", { onclick: () => uploadRules(done) }, "Upload rules…"),
  el("button", { class: "main", onclick: () => { location.hash = "rules/new"; } }, "Make a rule"));

async function ruleList(view) {
  const holder = el("div", { class: "split" });
  const summary = el("div");
  const bulk = el("div", { class: "bar" });
  let rules = [];
  let days = 30;
  let chosen = null;
  let limit = SHOWN;

  const found = () => {
    const words = ruleFilter.search.toLowerCase().split(/\s+/).filter(Boolean);
    const fits = {
      "": () => true,
      yes: (r) => alertsOf(r) > 0,
      noisy: (r) => matches(r, "false_alarm") > 0,
      recorded: (r) => matches(r, "quiet") > 0,
      unseen: (r) => r.unseen,
    }[ruleFilter.fired];
    return rules.filter((r) =>
      (ruleFilter.mode === "" || (ruleFilter.mode === "changed" ? r.mode !== r.default || r.chosen_level : r.mode === ruleFilter.mode))
      && (ruleFilter.level === "" || levelOf(r) === ruleFilter.level)
      && (ruleFilter.source === "" || r.source === ruleFilter.source)
      && fits(r)
      && words.every((w) => r.words.includes(w)));
  };
  const draw = () => {
    const all = found();
    summary.replaceChildren(...shares(rules, ruleFilter.mode, (mode) => { ruleFilter.mode = mode; sources(); again(); }));
    const rows = all.slice(0, limit).map((r) => ruleRow(r, run(() => pick(r.id))));
    if (all.length > limit) rows.push(el("button", { class: "row", onclick: () => { limit += SHOWN; draw(); } }, el("span"), `Show more of ${all.length.toLocaleString()}`));
    if (!rows.length) rows.push(el("p", { class: "empty" }, "No rules match."));
    const some = all.length > 0 && all.length < rules.length;
    bulk.replaceChildren(...(some ? [el("span", { class: "dim grow" }, `${plural(all.length, "rule")} found`),
      ...bulkButtons(all, load)] : []));
    fillSplit(holder, rows, chosen, days, run(() => pick(null)), load);
  };
  const pick = async (id) => {
    chosen = id ? await ruleInFull(rules, id) : null;
    ruleSelected = id;
    draw();
  };
  const load = async () => {
    ({ rules, days } = await loadRules());
    sources();
    await pick(ruleSelected);
  };
  const again = () => { limit = SHOWN; draw(); };
  const pickers = el("div", { class: "bar" });
  const search = el("input", { type: "search", placeholder: "Name, technique such as T1055, id…", oninput: () => { ruleFilter.search = search.value; again(); } });
  const sources = () => {
    const names = [...new Set(rules.map((r) => r.source))].sort();
    const pickFor = (label, name, choices) => el("label", {}, label, choice(ruleFilter[name], choices, (v) => { ruleFilter[name] = v; again(); }, label));
    search.value = ruleFilter.search;
    pickers.replaceChildren(
      pickFor("Status", "mode", { "": "All", ...MODES, changed: "Changed by you" }),
      pickFor("Level", "level", { "": "Any", ...Object.fromEntries([...LEVELS].reverse().map((l) => [l, capital(l)])) }),
      pickFor("Source", "source", { "": "All", ...Object.fromEntries(names.map((s) => [s, sourceName(s)])) }),
      pickFor("Matches", "fired", { "": "Any", yes: "Raised alerts lately", noisy: "Had alerts dismissed", recorded: "Recorded matches", unseen: "No data to look at" }),
      el("label", { class: "grow" }, "Search", search));
  };
  await load();
  // As wide as the matrix, so that nothing jumps between the two views.
  view.classList.add("wide");
  view.append(viewBar("list", load), summary, pickers, bulk, holder);
  return async () => {};
}

// --- the other tabs

async function suggestionList(view, reload) {
  const all = await api("/api/suggestions");
  const card = (title, text, ...actions) => el("div", { class: "card" }, el("strong", {}, title), el("p", {}, text), el("div", { class: "actions" }, actions));
  const button = (text, onclick, main) => el("button", { class: main ? "main" : null, onclick }, text);
  const editor = (s) => run(async () => {
    const list = await api("/api/alerts?" + new URLSearchParams({ rule: s.rule, program: s.program, state: s.kind === "flood" ? "open" : "false_alarm" }));
    await exceptionEditor({ rule: s.rule, title: s.title, alert: list[0]?.body, program: s.program }, reload);
  });
  const draw = {
    dismissed: (s) => card(s.title, `You dismissed ${plural(s.count, "alert")} of this rule from ${programName(s.program)}, and none turned out to be real. An exception would keep them away.`,
      button("Make an exception", editor(s), true), button("Open the rule", () => openRule(s.rule))),
    flood: (s) => card(s.title, `${plural(s.count, "open alert")} from ${programName(s.program)}. Look at one or two; if they are harmless, an exception closes them all.`,
      button("Show them", () => showAlerts({ state: "open", rule: s.rule, program: s.program }, s.title), true), button("Make an exception", editor(s))),
    ready: (s) => card(`${plural(s.rules.length, "rule")} proved quiet`, `In “watch only” for ${s.days} days or longer without a single match. They can raise alerts now.`,
      button("Turn them on", () => decide(s.rules.map((id) => ({ id, title: id })), "on", reload), true)),
    unused: (s) => card("Exception no longer used", `“${s.reason}” (${s.title ?? "every rule"}) hid nothing for ${s.days} days. Fewer exceptions leave fewer places to hide.`,
      button("Show exceptions", () => { location.hash = "rules/exceptions"; }, true)),
    rejected: (s) => card(`${s.machine} cannot use ${plural(s.count, "rule")}`, "Its sensor may be older than the rules. Its log says which ones."),
    old_sensor: (s) => card(`${s.machine} runs an older sensor`, "It keeps its own copy of the rules. This server applies “watch only”, “off”, levels and exceptions for it, but rules you turn on reach it only after an update."),
  };
  view.append(el("div", { class: "cards" }, all.length
    ? all.map((s) => draw[s.kind]?.(s)).filter(Boolean)
    : el("p", { class: "empty" }, "Nothing to decide right now. Suggestions appear when a rule is noisy, when a rule on trial proved quiet, or when an exception is no longer needed.")));
}

async function exceptionList(view, reload) {
  const [{ own, delivered }, { machines }] = await Promise.all([api("/api/exceptions"), api("/api/overview")]);
  const names = Object.fromEntries(machines.map((m) => [m.id, m.name]));
  view.append(
    el("div", { class: "cards" }, own.length
      ? own.map((e) => exceptionCard(e, reload, names))
      : el("p", { class: "empty" }, "No exceptions yet. Open an alert and choose “Ignore from now on”.")),
    el("h2", {}, `Delivered with the rules (${delivered.length})`),
    el("div", { class: "cards" }, delivered.map((e) => el("div", { class: "card" },
      el("strong", {}, e.title), el("div", {}, e.reason),
      el("pre", {}, Object.entries(e.when).map(([k, v]) => `${k}: ${[v].flat().join(", ")}`).join("\n"))))));
}

async function dismissedList(view, reload) {
  const groups = await api("/api/dismissed");
  const card = (g) => el("div", { class: "card" },
    el("strong", {}, g.title),
    el("div", {}, `${plural(g.count, "alert")} from ${programName(g.program)}, last ${ago(g.last, Date.now())}`),
    g.note && el("div", {}, `Note: ${g.note}`),
    g.program && el("div", { class: "dim" }, g.program),
    g.covered && el("div", { class: "good" }, "An exception now keeps these away."),
    g.real > 0 && el("p", { class: "note" }, `${plural(g.real, "other alert")} of this rule was handled as real, so be careful with exceptions.`),
    el("div", { class: "actions" },
      el("button", { onclick: () => showAlerts({ state: "false_alarm", rule: g.rule, program: g.program }, g.title) }, "Show"),
      !g.covered && el("button", { onclick: run(async () => {
        const list = await api("/api/alerts?" + new URLSearchParams({ rule: g.rule, program: g.program, state: "false_alarm" }));
        await exceptionEditor({ rule: g.rule, title: g.title, alert: list[0]?.body, program: g.program }, reload);
      }) }, "Make an exception"),
      el("button", { class: "plain", onclick: run(async () => { await api(`/api/alerts/${g.alert}`, { state: "open", note: g.note, similar: true }); await reload(); }) }, "Reopen all")));
  view.append(el("div", { class: "cards" }, groups.length ? groups.map(card) : el("p", { class: "empty" }, "You have not dismissed any alerts.")));
}

function changeText(change, only) {
  const name = (rule) => `“${change.rules[rule]?.title ?? rule}”`;
  if (change.kind === "own") return ownChangeText(change);
  if (change.kind === "exception") {
    const e = change.after ?? change.before;
    const verb = change.after && change.before ? "Changed" : change.after ? "Added" : "Removed";
    return `${verb} an exception for ${only ? "this rule" : e.rule ? name(e.rule) : "every rule"}: ${e.when.map(when).join(", and ")}`;
  }
  // What a rule does and how loud it is, including what was left as delivered.
  const state = (s) => ({ mode: s.mode ?? change.rules[s.rule]?.mode, level: s.level ?? change.rules[s.rule]?.level });
  const first = change.after[0];
  const [old, fresh] = [state(change.before.find((s) => s.rule === first.rule) ?? first), state(first)];
  const steps = (from) => [
    old.mode !== fresh.mode && `${from ? `${MODES[old.mode]} → ` : ""}${MODES[fresh.mode]}`,
    old.level !== fresh.level && `${from ? `level ${old.level} → ` : "level "}${fresh.level}`,
  ].filter(Boolean).join(", ");
  if (change.count === 1) return `${only ? "" : `${name(first.rule)}: `}${steps(true)}`;
  return `${plural(change.count, "rule")} set to ${steps(false) || MODES[fresh.mode]}, such as ${name(first.rule)}`;
}

async function historyList(view, reload) {
  const changes = await api("/api/changes");
  view.append(el("div", { class: "cards" }, changes.length
    ? changes.map((c) => el("div", { class: "card line" },
      el("div", { class: "grow" }, el("div", {}, changeText(c)), el("div", { class: "dim" }, [time(c.ts), c.note].filter(Boolean).join(" · "))),
      el("button", { onclick: run(async () => { await api(`/api/changes/${c.id}/undo`, {}); await reload(); }) }, "Undo")))
    : el("p", { class: "empty" }, "No changes yet. Everything you change about rules appears here, and can be undone.")));
}

async function rulesView(view) {
  const wanted = location.hash.split("/")[1];
  const draws = { list: ruleList, matrix: matrixView, new: makerView, edit: makerView, suggestions: suggestionList, exceptions: exceptionList, dismissed: dismissedList, history: historyList };
  const page = Object.hasOwn(draws, wanted) ? wanted : "list";
  const tab = Object.hasOwn(TABS, page) ? page : "list";
  const pending = await api("/api/suggestions");
  const content = el("div");
  view.replaceChildren(
    el("nav", { class: "tabs", "aria-label": "Rule management" }, Object.entries(TABS).map(([name, text]) =>
      el("a", { href: name === "list" ? "#rules" : `#rules/${name}`, "aria-current": name === tab ? "page" : null },
        text, name === "suggestions" && pending.length > 0 && el("b", {}, ` ${pending.length}`)))),
    content);
  await draws[page](content, () => show());
  view.classList.toggle("wide", content.classList.contains("wide"));
  // Nothing here changes by itself in a way worth losing one's place for.
  return async () => {};
}
