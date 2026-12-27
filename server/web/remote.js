"use strict";

// Commands for one machine. What it answers is text that an attacker may have
// chosen, so it only ever reaches the page through el().

const REMOTE_QUICK = ["ps", "netstat", "services", "tasks", "reg HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "dns", "help"];

async function remoteView(view) {
  const id = Number(location.hash.split("/")[1]);
  const { machines, now } = await api("/api/overview");
  const machine = machines.find((m) => m.id === id);
  if (!machine) {
    view.append(el("p", { class: "empty" }, "There is no such machine any more."));
    return async () => {};
  }
  const log = el("div", { class: "cards" });
  const state = el("div");
  const cards = new Map();
  const typed = [];
  let place = 0;
  let mine = new Set();

  const open = async (action, box) => {
    const full = await api(`/api/actions/${action.id}`);
    const output = full.result?.output;
    box.replaceChildren(...[
      full.result?.text && full.result.text !== "Done." && el("p", { class: full.state === "done" ? "note" : "high" }, full.result.text),
      output && el("pre", { class: "tall" }, output),
      full.state === "done" && !output && el("p", { class: "dim" }, "It printed nothing."),
      output && el("div", { class: "actions" }, copyButton(output)),
    ].filter(Boolean));
  };

  const card = (action) => {
    const busy = WAITING.includes(action.state);
    const answer = el("div", {}, busy && el("p", { class: "dim" }, OUTCOME[action.state]));
    const fold = el("details", { open: mine.has(action.id) },
      el("summary", {}, el("code", {}, action.target.line), " ", el("span", { class: "dim" }, ago(action.created, Date.now())), busy && el("span", { class: "spin inline-spin", "aria-hidden": "true" })),
      answer);
    let loaded = busy;
    const load = run(async () => {
      if (loaded || !fold.open) return;
      loaded = true;
      if (action.state === "expired") answer.replaceChildren(el("p", { class: "high" }, "The machine did not answer in time. It may still have carried the command out."));
      else await open(action, answer);
    });
    fold.addEventListener("toggle", load);
    if (fold.open) load();
    return el("div", { class: "card" }, fold);
  };

  const draw = async () => {
    const [actions, overview] = await Promise.all([api(`/api/actions?machine=${id}`), api("/api/overview")]);
    const current = overview.machines.find((m) => m.id === id);
    const why = cannotAct(current, overview.now);
    state.replaceChildren(...[
      why && el("p", { class: "note" }, current && overview.now - current.last_seen >= ONLINE_MS ? "This machine is offline. A command waits two minutes for it." : why),
      current?.status?.isolated && el("p", { class: "note" }, "This machine is isolated. Commands still reach it."),
      el("p", { class: "dim" }, current?.status?.remote_run
        ? "“run” is allowed here: it runs any PowerShell with full rights. Everything typed is kept below."
        : "These commands only look, they change nothing. Everything typed is kept below. To also run PowerShell, its administrator types on that machine: edr remote allow"),
    ].filter(Boolean));
    const commands = actions.filter((a) => a.kind === "command");
    for (const action of commands.slice(0, 50).reverse()) {
      const known = cards.get(action.id);
      if (known?.state === action.state) continue;
      const fresh = card(action);
      if (known) known.node.replaceWith(fresh);
      else log.prepend(fresh);
      cards.set(action.id, { state: action.state, node: fresh });
    }
    return commands.some((a) => WAITING.includes(a.state));
  };

  const line = el("input", { class: "command", "aria-label": "Command", placeholder: "Type a command, such as: ls C:\\Users\\Public", spellcheck: "false", autocomplete: "off", autocapitalize: "off", maxlength: 4000 });
  const message = el("p", { class: "error", role: "alert" });
  const send = async (text) => {
    message.textContent = "";
    const answer = await api("/api/actions", { machine: id, kind: "command", target: { line: text } });
    mine = new Set([...mine, answer.id]);
    typed.push(text);
    place = typed.length;
    let busy = await draw();
    hurryWhile(() => busy, async () => { busy = await draw(); });
  };
  const failed = (error) => {
    if (error.status === 401) start();
    else message.textContent = error.message;
  };
  line.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
    event.preventDefault();
    place = Math.min(typed.length, Math.max(0, place + (event.key === "ArrowUp" ? -1 : 1)));
    line.value = typed[place] ?? "";
  });
  const form = el("form", {
    onsubmit: async (event) => {
      event.preventDefault();
      const text = line.value.trim();
      if (!text) return;
      try {
        // Whoever only wanted to look should not change something by a slip.
        if (/^run\s/i.test(text) && !(await sure(machine, text))) return;
        await send(text);
        line.value = "";
      } catch (error) {
        failed(error);
      }
      line.focus();
    },
  }, el("div", { class: "typing" }, line, el("button", { class: "main" }, "Send")), message);

  await draw();
  view.append(
    el("div", { class: "bar" }, el("h1", { class: "grow" }, `Commands on ${machine.name}`), el("a", { href: "#machines" }, "All machines")),
    state,
    form,
    el("div", { class: "actions quick" }, REMOTE_QUICK.map((text) => el("button", { class: "small", onclick: () => send(text).catch(failed) }, text.startsWith("reg") ? "autostart (reg)" : text))),
    log,
  );
  setTimeout(() => line.focus(), 0);
  return async () => { await draw(); };
}

function sure(machine, text) {
  return new Promise((resolve) => {
    const box = $("dialog");
    const answer = (yes) => { box.removeEventListener("close", no); box.close(); resolve(yes); };
    const no = () => answer(false);
    dialog(
      el("h1", {}, `Run this on ${machine.name}?`),
      el("pre", {}, text.replace(/^run\s+/i, "")),
      el("p", { class: "note" }, "It runs with full rights and can change anything on that machine. It is ended after 60 seconds at the latest."),
      el("div", { class: "actions" }, el("button", { class: "main danger", onclick: () => answer(true) }, "Run it"), el("button", { onclick: no, autofocus: true }, "Cancel")));
    box.addEventListener("close", no);
  });
}
