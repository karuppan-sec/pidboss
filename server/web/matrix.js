"use strict";

// The rules arranged by what they look for: MITRE's ATT&CK matrix, and the
// rules within one technique. Uses the helpers in app.js and rules.js.

const NO_TECHNIQUE = "none";
const SHOWS = { "": "All techniques", on: "With a rule that is on", off: "Only rules that are off", none: "Without any rule" };
const matrixFilter = { show: "", search: "", left: 0, top: 0 };
const techniqueFilter = { id: "", part: "", mode: "" };

const whole = (id) => id.split(".")[0];
const inMode = (rules, mode) => rules.filter((r) => r.mode === mode);

// How green a technique is: by its rules that are on, as only they raise alerts.
const HEAT = { 1: "1–2 on", 2: "3–9", 3: "10–29", 4: "30 or more" };
const heat = (on) => (on === 0 ? null : on < 3 ? 1 : on < 10 ? 2 : on < 30 ? 3 : 4);

/// How many rules run and how many do not. "Watch only" is named if used.
function modeCounts(rules) {
  if (!rules.length) return el("span", { class: "counts dim" }, "no rules");
  const [on, quiet, off] = Object.keys(MODES).map((mode) => inMode(rules, mode).length);
  return el("span", { class: "counts" },
    el("span", { class: on ? "on" : "dim" }, `${on.toLocaleString()} on`),
    quiet > 0 && el("span", { class: "quiet" }, `${quiet.toLocaleString()} watch only`),
    el("span", { class: "dim" }, `${off.toLocaleString()} off`));
}

// The rules of each technique, with those of its parts.
function byTechnique(rules) {
  const found = new Map();
  for (const rule of rules) {
    for (const id of new Set(rule.techniques.map(whole))) {
      if (!found.has(id)) found.set(id, []);
      found.get(id).push(rule);
    }
  }
  return found;
}

async function matrixView(view) {
  const id = location.hash.split("/")[2];
  const [attack, { rules, days }] = await Promise.all([api("/api/attack"), loadRules()]);
  if (id === NO_TECHNIQUE || Object.hasOwn(attack.names, id)) return techniqueView(view, attack, id, rules, days);

  view.classList.add("wide");
  const within = byTechnique(rules);
  const of = (id) => within.get(id) ?? [];
  const all = Object.keys(attack.names).filter((id) => id === whole(id));
  const active = (id) => inMode(of(id), "on").length;
  const running = (id) => of(id).some((r) => r.mode !== "off");
  const without = rules.filter((r) => !r.techniques.length);
  const fits = {
    "": () => true,
    on: (id) => of(id).some((r) => r.mode === "on"),
    off: (id) => of(id).length > 0 && !running(id),
    none: (id) => !of(id).length,
  };

  const look = (id) => (!of(id).length ? "technique bare" : !active(id) && running(id) ? "technique watched" : "technique");
  const cell = (id) => el("a", { class: look(id), "data-heat": heat(active(id)), href: `#rules/matrix/${id}` },
    el("strong", {}, attack.names[id]), el("small", { class: "dim" }, id), modeCounts(of(id)));
  const board = el("div", { class: "matrix", role: "region", "aria-label": "ATT&CK matrix", tabindex: "0" });
  const draw = () => {
    const words = matrixFilter.search.toLowerCase().split(/\s+/).filter(Boolean);
    const named = (id) => words.every((w) => `${id} ${attack.names[id]}`.toLowerCase().includes(w));
    const columns = attack.tactics.map((tactic) => {
      const cells = tactic.techniques.filter((id) => fits[matrixFilter.show](id) && named(id));
      // A rule may look for several techniques of one tactic, and counts once.
      const inside = [...new Set(tactic.techniques.flatMap(of))];
      return cells.length > 0 && el("section", { "aria-label": tactic.name },
        el("header", {}, el("h2", {}, tactic.name), modeCounts(inside)),
        cells.map(cell));
    }).filter(Boolean);
    board.replaceChildren(...(columns.length ? columns : [el("p", { class: "empty" }, "No technique matches.")]));
  };
  board.addEventListener("scroll", () => Object.assign(matrixFilter, { left: board.scrollLeft, top: board.scrollTop }));

  const search = el("input", { type: "search", placeholder: "Name or number, such as T1055", oninput: () => { matrixFilter.search = search.value; draw(); } });
  search.value = matrixFilter.search;
  const { left, top } = matrixFilter;
  draw();
  view.append(
    viewBar("matrix", () => show()),
    el("p", {}, `${plural(rules.length - without.length, "rule")} in ${within.size} of ${all.length} techniques. In ${all.filter(active).length} techniques at least one rule is on. `,
      without.length > 0 && el("a", { href: `#rules/matrix/${NO_TECHNIQUE}` }, `${plural(without.length, "rule")} without a technique`)),
    el("p", { class: "dim" }, "A rule here knows some ways of doing this, not every way. Click a technique to see its rules."),
    el("div", { class: "bar" },
      el("label", {}, "Show", choice(matrixFilter.show, SHOWS, (v) => { matrixFilter.show = v; draw(); }, "Show")),
      el("label", { class: "grow" }, "Find a technique", search)),
    el("div", { class: "key", "aria-label": "What the colours mean" }, "Rules that are on:",
      Object.entries(HEAT).map(([step, text]) => el("span", {}, el("span", { class: "swatch", "data-heat": step }), text)),
      el("span", {}, el("span", { class: "swatch watched" }), "only watched"),
      el("span", {}, el("span", { class: "swatch idle" }), "all off"),
      el("span", {}, el("span", { class: "swatch bare" }), "no rule")),
    board,
    el("p", { class: "dim small-print" }, `ATT&CK ${attack.version}. ${attack.notice}`));
  // Coming back from a technique, the matrix is where it was.
  requestAnimationFrame(() => board.scrollTo(left, top));
}

function techniqueView(view, attack, id, rules, days) {
  view.classList.add("wide");
  if (techniqueFilter.id !== id) Object.assign(techniqueFilter, { id, part: "", mode: "" });
  const none = id === NO_TECHNIQUE;
  const top = none ? id : whole(id);
  if (id !== top) techniqueFilter.part = id;
  const parts = none ? [] : [top, ...Object.keys(attack.names).filter((n) => n.startsWith(`${top}.`))];
  const holder = el("div", { class: "split" });
  const pickers = el("div");
  const bulk = el("div", { class: "bar" });
  let chosen = null;
  let limit = SHOWN;
  let mine = [];

  const draw = () => {
    const inPart = mine.filter((r) => !techniqueFilter.part || r.techniques.includes(techniqueFilter.part));
    const shown = techniqueFilter.mode ? inMode(inPart, techniqueFilter.mode) : inPart;
    const again = (change) => { Object.assign(techniqueFilter, change); limit = SHOWN; draw(); };
    const part = (value, name, inside) => el("button", { class: "part-of", disabled: !inside.length, "aria-pressed": String(techniqueFilter.part === value), onclick: () => again({ part: value }) },
      el("span", {}, name), modeCounts(inside));
    pickers.replaceChildren(...[
      parts.length > 1 && el("div", { class: "parts", role: "group", "aria-label": "Sub-technique" },
        part("", "All of it", mine),
        parts.map((p) => part(p, p === top ? "No sub-technique named" : `${p} ${attack.names[p]}`, mine.filter((r) => r.techniques.includes(p))))),
      el("div", { class: "inline showing" }, el("span", { class: "dim" }, "Show"), el("div", { class: "modes", role: "group", "aria-label": "Show" },
        Object.entries({ "": "All", ...MODES }).map(([mode, text]) =>
          el("button", { "aria-pressed": String(techniqueFilter.mode === mode), onclick: () => again({ mode }) },
            `${text} (${(mode ? inMode(inPart, mode) : inPart).length.toLocaleString()})`)))),
    ].filter(Boolean));
    bulk.replaceChildren(...bulkButtons(shown, load));
    const rows = shown.slice(0, limit).map((r) => ruleRow(r, run(() => pick(r.id))));
    if (shown.length > limit) rows.push(el("button", { class: "row", onclick: () => { limit += SHOWN; draw(); } }, el("span"), `Show more of ${shown.length.toLocaleString()}`));
    if (!rows.length) rows.push(el("p", { class: "empty" }, mine.length ? "No rules match." : "No rule looks for this yet."));
    fillSplit(holder, rows, chosen, days, run(() => pick(null)), load);
  };
  const pick = async (rule) => {
    chosen = rule ? await ruleInFull(rules, rule) : null;
    ruleSelected = rule;
    draw();
  };
  const sort = () => { mine = rules.filter((r) => (none ? !r.techniques.length : r.techniques.some((t) => whole(t) === top))); };
  const load = async () => {
    ({ rules, days } = await loadRules());
    sort();
    await pick(mine.some((r) => r.id === ruleSelected) ? ruleSelected : null);
  };

  sort();
  ruleSelected = null;
  draw();
  const tactics = attack.tactics.filter((t) => t.techniques.includes(top)).map((t) => t.name);
  view.append(
    el("div", { class: "crumbs" }, el("a", { href: "#rules/matrix" }, "← ATT&CK matrix"),
      !none && el("a", { href: `https://attack.mitre.org/techniques/${top}/`, target: "_blank", rel: "noopener noreferrer" }, "Read about it at MITRE")),
    el("h1", { class: "spaced" }, none ? "Rules without a technique" : `${top} ${attack.names[top]}`),
    el("p", { class: "dim" }, none
      ? "Most only record that something happened, such as a logoff, or have a blank to fill in. No attack technique fits them."
      : `Tactic: ${tactics.join(", ")}`),
    pickers, bulk, holder);
}
