"use strict";

// Uploading rules of one's own: pick files or paste, see what is usable, then
// decide how they start.

const OWN = "Your own";

function uploadRules(done) {
  const files = el("input", { type: "file", multiple: true, accept: ".yml,.yaml" });
  const pasted = el("textarea", { class: "paste", spellcheck: "false", placeholder: "title: …\nlogsource:\n  category: process_creation\ndetection:\n  …" });
  const note = el("input", { maxlength: 500, placeholder: "Where they come from (optional, shown in the history)" });
  const message = el("p", { class: "error", role: "alert" });
  const result = el("div", { "aria-live": "polite" });
  const add = el("button", { class: "main", type: "button", disabled: true }, "Add");
  let mode = "quiet";
  let upload = [];
  let turn = 0;

  const look = async () => {
    const mine = ++turn;
    add.disabled = true;
    message.textContent = "";
    try {
      const chosen = await Promise.all([...files.files].map(async (f) => ({ name: f.name, text: await f.text() })));
      if (pasted.value.trim()) chosen.push({ name: "pasted", text: pasted.value });
      if (mine !== turn) return;
      upload = chosen;
      if (!chosen.length) return void result.replaceChildren();
      const { rules } = await api("/api/own/check", { files: chosen });
      if (mine !== turn) return;
      const good = rules.filter((r) => !r.problem);
      const bad = rules.length - good.length;
      const about = (r) => el("li", {},
        el("strong", {}, r.title || r.file), " ",
        r.problem
          ? el("span", { class: "high" }, `cannot be used: ${r.problem}`)
          : el("span", { class: "dim" }, [r.level, r.category.replace("service:", "the log ").replaceAll("_", " "), r.replaces && "replaces your earlier version"].filter(Boolean).join(" · ")),
        r.hints.map((h) => el("div", { class: "dim" }, h)));
      const order = [...rules].sort((a, b) => Boolean(b.problem) - Boolean(a.problem));
      result.replaceChildren(
        el("p", {}, rules.length ? `${plural(good.length, "rule")} can be used${bad ? `, ${bad} cannot` : ""}.` : "There is no rule in it."),
        el("ul", { class: "found" }, order.slice(0, 100).map(about)),
        ...(order.length > 100 ? [el("p", { class: "dim" }, `And ${order.length - 100} more.`)] : []));
      add.disabled = good.length === 0;
      add.textContent = good.length ? `Add ${plural(good.length, "rule")}` : "Add";
    } catch (error) {
      if (mine === turn) message.textContent = error.message;
    }
  };
  let waiting;
  files.addEventListener("change", look);
  pasted.addEventListener("input", () => { clearTimeout(waiting); waiting = setTimeout(look, 400); });
  add.addEventListener("click", async () => {
    add.disabled = true;
    message.textContent = "";
    try {
      const answer = await api("/api/own", { files: upload, mode, note: note.value });
      $("dialog").close();
      Object.assign(ruleFilter, { mode: "", level: "", source: OWN, fired: "", search: "" });
      ruleSelected = answer.rules.length === 1 ? answer.rules[0] : null;
      await done();
    } catch (error) {
      message.textContent = error.message;
      add.disabled = false;
    }
  });
  dialog(
    el("h1", {}, "Upload rules"),
    el("p", {}, "Rules in the Sigma format, one or several in each file. Your rules stay when PIDboss is updated, and are part of the backup."),
    el("div", { class: "uploading" },
      el("label", {}, "Files (.yml)", files),
      el("label", {}, "Or paste them here", pasted),
      result,
      el("label", {}, "New rules start as", choice(mode, { quiet: "Watch only: record matches, no alerts (recommended)", on: "On: raise alerts at once", off: "Off" }, (v) => { mode = v; }, "New rules start as")),
      el("label", {}, "Note", note),
      message),
    el("div", { class: "actions" }, add, el("button", { type: "button", onclick: () => $("dialog").close() }, "Cancel")));
}

function removeOwnRule(rule, done) {
  dialog(
    el("h1", {}, `Remove “${rule.title}”?`),
    el("p", {}, "Machines stop checking for it. Its alerts stay. You can undo this in the history."),
    el("div", { class: "actions" },
      el("button", { class: "main", onclick: run(async () => {
        await api(`/api/own/${encodeURIComponent(rule.id)}/remove`, {});
        $("dialog").close();
        ruleSelected = null;
        await done();
      }) }, "Remove"),
      el("button", { onclick: () => $("dialog").close() }, "Cancel")));
}

/// One line for the history.
function ownChangeText(change) {
  const [old, fresh] = [change.before ?? [], change.after ?? []];
  const first = `“${(fresh[0] ?? old[0])?.title}”`;
  const what = change.count === 1 ? first : `${plural(change.count, "rule")} of your own, such as ${first}`;
  return `${!fresh.length ? "Removed" : old.length === 0 ? "Added" : old.length < fresh.length ? "Added or replaced" : "Replaced"} ${what}`;
}
