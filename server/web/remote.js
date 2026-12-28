"use strict";

// Commands for one machine, in the manner of a terminal. What it answers is
// text that an attacker may have chosen, so it only ever reaches the page
// through el().

const REMOTE_QUICK = ["ps", "netstat", "services", "tasks", "reg HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "dns", "help"];
/// Of older commands, the answer is only fetched when someone wants it.
const REMOTE_READY = 6;
const REMOTE_KEPT = 50;
/// Up to which command each screen was cleared. The record itself stays.
const remoteCleared = new Map();

async function remoteView(view) {
  const id = Number(location.hash.split("/")[1]);
  const [{ machines }, { help }] = await Promise.all([api("/api/overview"), api("/api/commands")]);
  const machine = machines.find((m) => m.id === id);
  if (!machine) {
    view.append(el("p", { class: "empty" }, "There is no such machine any more."));
    return async () => {};
  }
  const words = [...help.split("\n").map((l) => /^[a-z]+/.exec(l)?.[0]).filter(Boolean), "help", "history", "clear"];
  const prompt = () => el("span", { class: "prompt", "aria-hidden": "true" }, `${machine.name}>`);
  const log = el("div", { role: "log", "aria-label": "Commands and answers" });
  const line = el("input", { "aria-label": `Command for ${machine.name}`, spellcheck: "false", autocomplete: "off", autocapitalize: "off", maxlength: 4000 });
  const state = el("span", { class: "term-state", role: "status" });
  const shown = new Map();
  const typed = [];
  let place = 0;
  let known = false;

  // Whoever scrolled up to read is left there.
  const keepingEnd = (work) => {
    const atEnd = screen.scrollHeight - screen.scrollTop - screen.clientHeight < 40;
    work();
    if (atEnd) screen.scrollTop = screen.scrollHeight;
  };
  const written = (text, when, ...answer) => el("div", { class: "term-entry" },
    el("div", { class: "term-line" }, prompt(), el("span", { class: "term-typed" }, text), when && el("time", { title: time(when) }, new Date(when).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))),
    answer);
  const say = (text, kind = "") => el("pre", { class: kind }, text);
  const local = (text, ...answer) => { log.append(written(text, Date.now(), ...answer)); screen.scrollTop = screen.scrollHeight; };

  const answerOf = async (action) => {
    const full = await api(`/api/actions/${action.id}`);
    const { output, text } = full.result ?? {};
    return [
      output && el("div", { class: "term-out" }, say(output), copyButton(output)),
      text && text !== "Done." && say(text, full.state === "done" ? "term-note" : "term-bad"),
      full.state === "done" && !output && say("(it printed nothing)", "term-dim"),
    ].filter(Boolean);
  };

  /// One command with its answer, or with what there is instead.
  const entry = (action, ready) => {
    const box = el("div");
    const fill = async () => {
      try {
        const answer = await answerOf(action);
        keepingEnd(() => box.replaceChildren(...answer));
      } catch (error) {
        if (error.status === 401) return start();
        box.replaceChildren(say(error.message, "term-bad"));
      }
    };
    if (WAITING.includes(action.state)) box.append(el("div", { class: "term-wait" }, el("span", { class: "spin", "aria-hidden": "true" }), OUTCOME[action.state]));
    else if (action.state === "expired") box.append(say("The machine did not answer in time. It may still have carried the command out.", "term-bad"));
    else if (ready) fill();
    else box.append(el("button", { class: "term-more", onclick: fill }, "Show the answer"));
    return written(action.target.line, action.created, box);
  };

  const draw = async () => {
    const [actions, overview] = await Promise.all([api(`/api/actions?machine=${id}`), api("/api/overview")]);
    const current = overview.machines.find((m) => m.id === id);
    const why = cannotAct(current, overview.now);
    const online = current && overview.now - current.last_seen < ONLINE_MS;
    const status = [
      online ? "online" : "offline, a command waits two minutes for it",
      current?.status?.isolated && "isolated, commands still reach it",
      online && why,
      current?.status?.remote_run ? "“run” is allowed: PowerShell with full rights" : "looking only, changes nothing",
    ].filter(Boolean).join(" · ");
    if (state.textContent !== status) state.replaceChildren(el("span", { class: `lamp ${online ? "up" : ""}`, "aria-hidden": "true" }), status);
    const cleared = remoteCleared.get(id);
    const commands = actions.filter((a) => a.kind === "command").slice(0, REMOTE_KEPT).reverse();
    if (!known) typed.push(...commands.map((a) => a.target.line).filter((l, i, all) => l !== all[i - 1]));
    if (!known) place = typed.length;
    known = true;
    const visible = commands.filter((a) => !cleared?.has(a.id));
    keepingEnd(() => visible.forEach((action, i) => {
      const old = shown.get(action.id);
      if (old?.state === action.state) return;
      const node = entry(action, Boolean(old) || i >= visible.length - REMOTE_READY);
      if (old) old.node.replaceWith(node);
      else log.append(node);
      shown.set(action.id, { state: action.state, node });
    }));
    return commands.some((a) => WAITING.includes(a.state));
  };

  const clear = () => {
    // What still waits for its answer stays, or the answer would never show.
    const [waiting, done] = [new Map(), remoteCleared.get(id) ?? new Set()];
    for (const [key, entry] of shown) if (WAITING.includes(entry.state)) waiting.set(key, entry); else done.add(key);
    remoteCleared.set(id, done);
    log.replaceChildren(...[...waiting.values()].map((entry) => entry.node));
  };
  const here = {
    clear, cls: clear,
    help: () => local("help", say(`${help}\nhistory           What was typed here before\nclear             Empties this screen. The record is kept\n\nTab completes a command, ↑ and ↓ bring back earlier ones, Ctrl+L clears.`)),
    history: () => local("history", say(typed.map((t, i) => `${String(i + 1).padStart(4)}  ${t}`).join("\n") || "Nothing yet.")),
  };
  const send = async (text) => {
    if (typed.at(-1) !== text) typed.push(text);
    place = typed.length;
    line.value = "";
    if (Object.hasOwn(here, text.toLowerCase())) return here[text.toLowerCase()]();
    // Whoever only wanted to look should not change something by a slip.
    if (/^run\s/i.test(text) && !(await sure(machine, text))) return local(text, say("Not sent.", "term-dim"));
    try {
      await api("/api/actions", { machine: id, kind: "command", target: { line: text } });
    } catch (error) {
      if (error.status === 401) return start();
      return local(text, say(error.message, "term-bad"));
    }
    let busy = await draw();
    screen.scrollTop = screen.scrollHeight;
    hurryWhile(() => busy, async () => { busy = await draw(); });
  };

  line.addEventListener("keydown", (event) => {
    const plain = !event.altKey && !event.metaKey;
    if (event.key === "ArrowUp" || event.key === "ArrowDown") {
      event.preventDefault();
      place = Math.min(typed.length, Math.max(0, place + (event.key === "ArrowUp" ? -1 : 1)));
      line.value = typed[place] ?? "";
      line.setSelectionRange(line.value.length, line.value.length);
    } else if (event.key === "Tab" && !event.shiftKey && plain) {
      // Without anything to complete, Tab moves on as everywhere else.
      const fits = line.value && !line.value.includes(" ") ? [...new Set(words)].filter((w) => w.startsWith(line.value.toLowerCase())) : [];
      if (!fits.length || fits[0] === line.value) return;
      event.preventDefault();
      if (fits.length === 1) line.value = `${fits[0]} `;
      else local(line.value, say(fits.join("   ")));
    } else if (event.ctrlKey && plain && event.key.toLowerCase() === "l") {
      event.preventDefault();
      clear();
    } else if (event.ctrlKey && plain && event.key.toLowerCase() === "c" && line.selectionStart === line.selectionEnd && getSelection().isCollapsed && line.value) {
      local(`${line.value}^C`);
      line.value = "";
      place = typed.length;
    }
  });
  const form = el("form", {
    class: "term-line term-input",
    onsubmit: (event) => {
      event.preventDefault();
      const text = line.value.trim();
      if (text) send(text).catch(showError).finally(() => line.focus());
    },
  }, prompt(), line);
  const screen = el("div", { class: "term-screen", tabindex: "-1", onclick: (event) => {
    // As in a terminal, a click anywhere goes to the line, unless it marked text.
    if (getSelection().isCollapsed && !event.target.closest("button")) line.focus();
  } }, log, form);

  await draw();
  view.classList.add("wide");
  view.append(
    el("div", { class: "bar" }, el("h1", { class: "grow" }, `Commands on ${machine.name}`), el("a", { href: "#machines" }, "All machines")),
    el("section", { class: "terminal", "aria-label": "Terminal" },
      el("div", { class: "term-head" }, el("strong", {}, machine.name), state),
      screen,
      el("div", { class: "term-quick" }, REMOTE_QUICK.map((text) => el("button", { onclick: () => send(text).catch(showError).finally(() => line.focus()) }, text.startsWith("reg") ? "autostart (reg)" : text)),
        el("button", { onclick: () => { clear(); line.focus(); } }, "clear"))),
    el("p", { class: "dim small-print" }, machine.status?.remote_run
      ? "Everything typed is kept, with its answer."
      : "Everything typed is kept, with its answer. To also run PowerShell, its administrator types on that machine: edr remote allow"));
  setTimeout(() => { screen.scrollTop = screen.scrollHeight; line.focus({ preventScroll: true }); }, 0);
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
