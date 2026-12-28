"use strict";

// Making a rule step by step, with the outcome beside it. The server writes the
// rule and tries it with the same engine that the sensors use. Uses the
// helpers in app.js, rules.js and alert.js.

const MAKER_HOWS = { is: "is exactly", contains: "contains", starts: "starts with", ends: "ends with", every: "contains all of", pattern: "fits the pattern" };
const JOINS = { all: "all of these are true", any: "one of these is true" };

// Each part of an event: Sigma's name, ours, a value as the sensor tells it, and
// how it is best compared.
const ACTOR = [
  ["Image", "Program", "C:\\Windows\\System32\\notepad.exe", "ends"],
  ["CommandLine", "Its command line", "\"C:\\Windows\\System32\\notepad.exe\" C:\\Users\\anna\\Documents\\notes.txt", "contains"],
  ["ParentImage", "Started by", "C:\\Windows\\explorer.exe", "ends"],
  ["ParentCommandLine", "Command line of what started it", "C:\\Windows\\Explorer.EXE", "contains"],
  ["AncestorImages", "Any program above it", "C:\\Windows\\System32\\cmd.exe|C:\\Windows\\explorer.exe|", "contains"],
];
const VERSION = [
  ["OriginalFileName", "Name its maker gave it", "NOTEPAD.EXE", "is"],
  ["Description", "What it says it is", "Notepad", "contains"],
  ["Company", "Company it names", "Microsoft Corporation", "contains"],
  ["Product", "Product it names", "Microsoft® Windows® Operating System", "contains"],
];
const BETWEEN = (verb) => [
  ["SourceImage", "Program that does it", "C:\\Windows\\System32\\Taskmgr.exe", "ends"],
  ["TargetImage", verb, "C:\\Windows\\System32\\notepad.exe", "ends"],
  ["SourceCommandLine", "Command line of the one that does it", "\"C:\\Windows\\System32\\Taskmgr.exe\" /4", "contains"],
  ["SourceUser", "Account of the one that does it", "DESKTOP-ANNA\\anna", "contains"],
  ["TargetUser", "Account of the other one", "DESKTOP-ANNA\\anna", "contains"],
];
const RUN_KEY = "HKU\\S-1-5-21-1111111111-2222222222-3333333333-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\OneDrive";

const KINDS = [
  { id: "process_creation", name: "A program starts", say: "a program starts", about: "The most useful place to begin. Most attacks start some program.",
    parts: [...ACTOR, ["User", "Account it runs as", "DESKTOP-ANNA\\anna", "contains"], ["IntegrityLevel", "Its rights: Low, Medium, High or System", "Medium", "is"], ...VERSION] },
  { id: "network_connection", name: "A program connects", say: "a program connects to the network", about: "Calls out, or is called from outside.",
    parts: [["DestinationIp", "Address that is called", "93.184.216.34", "starts"], ["DestinationPort", "Port that is called", "443", "is"], ["DestinationHostname", "Name behind the address", "example.com", "ends"], ["Initiated", "Called out: true or false", "true", "is"], ...ACTOR, ["SourceIp", "Address the call comes from", "10.0.0.2", "starts"], ["Protocol", "Protocol: tcp or udp", "tcp", "is"]] },
  { id: "dns_query", name: "A name is looked up", say: "a program looks up an internet name", about: "Before most connections, a program asks for the address of a name.",
    parts: [["QueryName", "Name", "example.com", "ends"], ...ACTOR, ["QueryResults", "Addresses it got", "::ffff:93.184.216.34;", "contains"]] },
  { id: "file_event", name: "A file appears", say: "a new file appears", about: "Created, or renamed to this name.",
    parts: [["TargetFilename", "The new file", "C:\\Users\\anna\\Downloads\\setup.exe", "ends"], ...ACTOR] },
  { id: "file_delete", name: "A file is deleted", say: "a file is deleted", about: "Such as logs or backups that someone wants gone.",
    parts: [["TargetFilename", "The deleted file", "C:\\Users\\anna\\Documents\\old-notes.txt", "ends"], ...ACTOR] },
  { id: "file_access", name: "A file is opened", say: "a program opens an existing file", about: "For files that few programs should read, such as saved passwords.",
    parts: [["FileName", "The opened file", "C:\\Users\\anna\\Documents\\taxes.xlsx", "ends"], ...ACTOR] },
  { id: "registry_set", name: "A setting is written", say: "a program writes a value in the registry", about: "Windows and most programs keep their settings in the registry.",
    parts: [["TargetObject", "The setting", RUN_KEY, "contains"], ["Details", "What was written", "DWORD (0x00000001)", "contains"], ...ACTOR] },
  { id: "image_load", name: "A library is loaded", say: "a program loads a library (DLL)", about: "Attackers like to hide inside a harmless program this way.",
    parts: [["ImageLoaded", "The library", "C:\\Windows\\System32\\msimg32.dll", "ends"], ["Signed", "Library is signed: true or false", "true", "is"], ["Signature", "Who signed it", "Microsoft Windows", "contains"], ...ACTOR, ["OriginalFileName", "Name the library's maker gave it", "gdiext", "is"]] },
  { id: "process_access", name: "A program is opened", say: "a program opens another running program", about: "The way to read passwords out of another program's memory.",
    parts: [...BETWEEN("Program that is opened"), ["GrantedAccess", "Rights it gets, such as 0x1410", "0x1410", "is"]] },
  { id: "create_remote_thread", name: "Code is put elsewhere", say: "a program starts code inside another program", about: "Rare in ordinary use, common in attacks.",
    parts: [...BETWEEN("Program the code runs in"), ["StartModule", "Library the code starts in", "C:\\Windows\\System32\\ntdll.dll", "ends"], ["StartFunction", "Function it starts with", "DbgUiRemoteBreakin", "contains"]] },
  { id: "ps_script", name: "PowerShell runs a script", say: "PowerShell runs a script", about: "Without “Script Block Logging”, Windows only records what it finds suspicious itself.",
    parts: [["ScriptBlockText", "Text of the script", "Get-ChildItem -Path C:\\Users\\anna\\Documents | Sort-Object Length", "contains"], ["Path", "Script file, empty if typed", "C:\\Users\\anna\\Documents\\backup.ps1", "ends"], ...ACTOR.slice(1)] },
  { id: "service:security", name: "Security log", say: "Windows writes into its Security log", more: true, about: "Sign-ins, accounts and groups. 4624 signed in, 4625 sign-in failed, 4720 account created, 4732 added to a group.",
    parts: [["EventID", "Number of the event", "4625", "is"], ["TargetUserName", "Account it is about", "anna", "is"], ["SubjectUserName", "Account that did it", "anna", "is"], ["LogonType", "Kind of sign-in: 2 at the PC, 3 network, 10 remote desktop", "3", "is"], ["IpAddress", "Address it came from", "192.0.2.25", "starts"], ["WorkstationName", "PC it came from", "LAPTOP-7", "is"], ["ProcessName", "Program that did it", "C:\\Windows\\System32\\svchost.exe", "ends"], ["TaskName", "Scheduled task", "\\Example\\Daily backup", "contains"], ["ServiceName", "New service", "ExampleBackup", "contains"], ["ShareName", "Shared folder", "\\\\*\\Finance", "ends"], ["RelativeTargetName", "File in the shared folder", "2026\\budget.xlsx", "ends"]] },
  { id: "service:system", name: "System log", say: "Windows writes into its System log", more: true, about: "Services. 7045 service installed, 7040 start type changed, 7034 service crashed.",
    parts: [["EventID", "Number of the event", "7045", "is"], ["Provider_Name", "Part of Windows that wrote it", "Service Control Manager", "is"], ["ServiceName", "Name of the new service", "Example Backup Service", "contains"], ["ImagePath", "Program or driver of the new service", "\"C:\\Program Files\\Example\\backup.exe\" --service", "contains"], ["AccountName", "Account the service runs as", "LocalSystem", "is"], ["param1", "Name of the service that changed", "Background Intelligent Transfer Service", "contains"]] },
  { id: "service:application", name: "Application log", say: "a program writes into the Application log", more: true, about: "What programs report themselves, such as installs and crashes.",
    parts: [["Provider_Name", "Program that wrote it", "MsiInstaller", "is"], ["EventID", "Number of the event", "1033", "is"], ["Data", "Text of the record", "Example App", "contains"], ["AppPath", "Program that crashed", "C:\\Windows\\System32\\notepad.exe", "ends"]] },
  { id: "service:windefend", name: "Microsoft Defender", say: "Microsoft Defender reports something", more: true, about: "1116 threat found, 1117 threat handled, 5001 protection off, 5007 setting changed.",
    parts: [["EventID", "Number of the event", "1116", "is"], ["ThreatName", "Name of the threat", "Virus:DOS/EICAR_Test_File", "contains"], ["Path", "Where it was found", "file:_C:\\Users\\anna\\Downloads\\eicar.com", "contains"], ["ProcessName", "Program that touched it", "C:\\Windows\\explorer.exe", "ends"], ["NewValue", "Setting after the change", "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\D:\\Backup = 0x0", "contains"]] },
  { id: "pipe_created", name: "A pipe is made", say: "a program makes or uses a named pipe", more: true, sysmon: true, about: "Programs talk to each other through named pipes. Attack tools do, too.",
    parts: [["PipeName", "Name of the pipe", "\\srvsvc", "contains"], ["EventType", "CreatePipe or ConnectPipe", "CreatePipe", "is"], ...ACTOR.slice(0, 3)] },
  { id: "driver_load", name: "A driver is loaded", say: "Windows loads a driver", more: true, sysmon: true, about: "Drivers have the highest rights of all.",
    parts: [["ImageLoaded", "The driver", "C:\\Windows\\System32\\drivers\\example.sys", "ends"], ["Signature", "Who signed it", "Microsoft Windows", "contains"], ["Hashes", "Fingerprints", "SHA256=E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", "contains"]] },
];
// Kinds that only text can reach still open here, such as "registry_event".
const kindOf = (id) => KINDS.find((k) => k.id === id) ?? { id, name: id.replace("service:", "Log: ").replaceAll("_", " "), say: `“${id}” happens`, about: "", parts: id.startsWith("service:") ? [["EventID", "Number of the event", "1", "is"]] : ACTOR };
const partOf = (kind, name) => kind.parts.find((p) => p[0] === name) ?? [name, name, "", "contains"];

const cond = (field, how, ...values) => ({ field, how, values });
const blank = (id = "process_creation") => {
  const [field, , , how] = kindOf(id).parts[0];
  return { id: null, title: "", description: "", level: "medium", techniques: [], harmless: [], category: id, join: "all", rows: [cond(field, how, "")], unless: [], catch: [], pass: [] };
};
const EXAMPLES = {
  office: { name: "An Office program starts a command shell", draft: { ...blank(), title: "Office program starts a command shell", level: "high", techniques: ["T1204.002", "T1059"],
    description: "A document should not start a command shell. Macros in attack documents do.",
    rows: [cond("ParentImage", "ends", "\\winword.exe", "\\excel.exe", "\\powerpnt.exe", "\\outlook.exe"), cond("Image", "ends", "\\cmd.exe", "\\powershell.exe", "\\pwsh.exe", "\\wscript.exe", "\\mshta.exe")],
    catch: [{ ParentImage: "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c whoami" }],
    pass: [{ ParentImage: "C:\\Windows\\explorer.exe", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe" }] } },
  downloads: { name: "A command shell runs something from Downloads", draft: { ...blank(), title: "Command shell runs a file from Downloads", level: "medium", techniques: ["T1204.002"],
    rows: [cond("Image", "ends", "\\cmd.exe", "\\powershell.exe", "\\wscript.exe", "\\mshta.exe"), cond("CommandLine", "contains", "\\Downloads\\")],
    catch: [{ Image: "C:\\Windows\\System32\\wscript.exe", CommandLine: "wscript.exe C:\\Users\\anna\\Downloads\\invoice.js" }],
    pass: [{ Image: "C:\\Windows\\System32\\wscript.exe", CommandLine: "wscript.exe C:\\Tools\\logon.vbs" }] } },
  calls: { name: "PowerShell calls out to the internet", draft: { ...blank("network_connection"), title: "PowerShell connects to the internet", level: "medium", techniques: ["T1059.001", "T1071.001"],
    rows: [cond("Image", "ends", "\\powershell.exe", "\\pwsh.exe"), cond("Initiated", "is", "true")], unless: [cond("DestinationIp", "starts", "10.", "192.168.", "127.", "::1", "fe80:")],
    catch: [{ Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", Initiated: "true", DestinationIp: "93.184.216.34", DestinationPort: "443" }],
    pass: [{ Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", Initiated: "true", DestinationIp: "192.168.1.20", DestinationPort: "5985" }] } },
  autostart: { name: "Something adds itself to the autostart", draft: { ...blank("registry_set"), title: "Program from a user's folder added to the autostart", level: "medium", techniques: ["T1547.001"],
    rows: [cond("TargetObject", "contains", "\\CurrentVersion\\Run\\", "\\CurrentVersion\\RunOnce\\"), cond("Details", "contains", "\\AppData\\", "\\Temp\\", "\\Public\\")], unless: [cond("Details", "contains", "\\Microsoft\\OneDrive\\", "\\Microsoft\\Teams\\")],
    catch: [{ TargetObject: RUN_KEY.replace("OneDrive", "Updater"), Details: "C:\\Users\\Public\\updater.exe" }],
    pass: [{ TargetObject: RUN_KEY, Details: "\"C:\\Users\\anna\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background" }] } },
  name: { name: "Someone looks up a certain internet name", draft: { ...blank("dns_query"), title: "Lookup of a name from our block list", level: "high", techniques: ["T1071.004"],
    rows: [cond("QueryName", "ends", "bad.example", "worse.example")], catch: [{ QueryName: "login.bad.example" }], pass: [{ QueryName: "example.com" }] } },
};

const copyOf = (value) => JSON.parse(JSON.stringify(value));
const begin = (draft = blank()) => ({ mode: "form", draft: copyOf(draft), text: "", editing: null, start: "quiet", note: "" });
// Stays while someone looks at another page.
let work = null;
/// A new rule that waits while another one is changed.
let waitingRule = null;

/// Whether somebody would miss this draft.
const worthKeeping = (w) => w && !w.editing && (w.mode === "text" || w.draft.title.trim() || w.draft.rows.some((r) => r.values.some((v) => v.trim())));

/// Asks before a draft makes room for another.
function giveUp(w) {
  if (!worthKeeping(w)) return Promise.resolve(true);
  return new Promise((resolve) => {
    const box = $("dialog");
    const answer = (yes) => { box.removeEventListener("close", no); box.close(); resolve(yes); };
    const no = () => answer(false);
    dialog(
      el("h1", {}, "Begin anew?"),
      el("p", {}, w.draft?.title.trim() ? `The rule “${w.draft.title.trim()}” is not saved yet.` : "The rule you were making is not saved yet."),
      el("div", { class: "actions" }, el("button", { class: "main danger", onclick: () => answer(true) }, "Give it up"), el("button", { onclick: no, autofocus: true }, "Keep it")));
    box.addEventListener("close", no);
  });
}

/// Draws a part of the page again and puts the keyboard back to where it was.
function keepingFocus(holder, draw) {
  const all = () => [...holder.querySelectorAll("button, select, input, textarea, summary")];
  const at = all().indexOf(document.activeElement);
  draw();
  if (at < 0) return;
  const now = all();
  (now[at] ?? now.at(-1))?.focus({ preventScroll: true });
}

// --- help with the texts

/// What people often get wrong, said where they typed it.
function advice(kind, r) {
  const values = r.values.filter((v) => v.trim());
  const [, , example, best] = partOf(kind, r.field);
  const path = best === "ends" && example.includes("\\");
  if (r.how === "pattern") return "* stands for anything, ? for one letter. The pattern must fit the whole text.";
  if (path && r.how === "is" && values.some((v) => !v.includes("\\"))) return "“Is exactly” needs the full path. For a name alone, take “ends with” and write \\name.exe.";
  if (path && r.how === "ends" && values.some((v) => !v.startsWith("\\") && !v.startsWith("."))) return "Begin with a backslash, such as \\cmd.exe. Otherwise notcmd.exe fits, too.";
  if (values.some((v) => /[*]/.test(v))) return "* means a real star here. If it should stand for anything, take “fits the pattern”.";
  if (["contains", "every"].includes(r.how) && values.some((v) => v.trim().length < 3)) return "Such a short text occurs almost everywhere.";
  if (values.some((v) => v.length > 120)) return "So long a text hardly comes twice. Keep only what would be the same next time.";
  if (r.field === "User" || r.field.endsWith("User")) return "Windows writes its own accounts in the PC's language, such as NT-AUTORITÄT\\SYSTEM.";
  return "";
}

/// The registry never says HKCU: a user's settings are under that user's number.
function tidyRegistry(r) {
  if (r.field !== "TargetObject") return false;
  let changed = false;
  r.values = r.values.map((v) => {
    const user = v.replace(/^(HKCU|HKEY_CURRENT_USER)(?=\\)/i, "");
    const all = user.replace(/^HKEY_LOCAL_MACHINE(?=\\)/i, "HKLM").replace(/^HKEY_USERS(?=\\)/i, "HKU");
    if (user !== v && r.how !== "every") r.how = "contains";
    changed ||= all !== v;
    return all;
  });
  return changed;
}

/// An example that fits the conditions, as far as they can be guessed.
function suggested(draft) {
  const kind = kindOf(draft.category);
  const sample = {};
  const rows = draft.join === "any" ? draft.rows.slice(0, 1) : draft.rows;
  for (const r of rows) {
    const values = r.values.filter((v) => v.trim());
    if (!values.length) continue;
    const example = partOf(kind, r.field)[2];
    const old = sample[r.field];
    const [first] = values;
    const folder = example.includes("\\") && first.startsWith("\\") ? "C:\\Example" : "";
    sample[r.field] = {
      is: () => first,
      starts: () => first + (old ?? "example"),
      ends: () => (old ?? folder) + first,
      contains: () => `${old ?? folder}${old && !old.endsWith("\\") && !first.startsWith("\\") ? " " : ""}${first}`,
      every: () => [old, ...values].filter(Boolean).join(" "),
      pattern: () => first.replaceAll("*", "example").replaceAll("?", "x"),
    }[r.how]();
  }
  return sample;
}

/// The part of a command that could come again: without the program's own path,
/// and up to the first long piece, which tends to be different each time.
function reusable(command) {
  const rest = command.replace(/^\s*("[^"]*"|\S+)\s*/, "");
  const words = [];
  for (const word of rest.split(" ")) {
    if (word.length > 40 || words.join(" ").length > 80) break;
    words.push(word);
  }
  return words.join(" ").trim() || rest.slice(0, 40).trim();
}

/// Each line in the form is a text of its own, so of several lines only the
/// longest is taken.
function oneLine(text) {
  const lines = String(text ?? "").split(/\r?\n/).map((l) => l.trim());
  return lines.length > 1 ? lines.sort((a, b) => b.length - a.length)[0].slice(0, 120).trim() : text;
}

/// What an alert says about its event, by Sigma's names.
function fromAlert(body, story) {
  const fields = {};
  const put = (name, value) => { if (typeof value === "string" && value) fields[name] = value; };
  const node = story?.nodes?.find((n) => n.key === body.process);
  const above = story?.nodes?.find((n) => n.key === node?.parent);
  put("Image", body.image);
  put("CommandLine", body.command_line);
  put("ParentImage", above?.image ?? body.lineage?.at(-2));
  put("ParentCommandLine", above?.command_line);
  put("User", node?.user);
  put("IntegrityLevel", node?.integrity);
  put("OriginalFileName", node?.original_name);
  put("Description", node?.description);
  put("Company", node?.company);
  // "Field = value", for what the rule itself looked at.
  for (const line of body.why ?? []) {
    const [, name, value] = /^(\w+) = (.*)$/s.exec(line) ?? [];
    if (name && !["(missing)", "(empty)"].includes(value)) put(name, value);
  }
  return fields;
}

async function draftFromAlert(id) {
  const { alert, story, rule } = await api(`/api/alerts/${id}`);
  const b = alert.body;
  const fields = fromAlert(b, story);
  const category = KINDS.some((k) => k.id === rule?.category) && b.kind === "rule" ? rule.category : "process_creation";
  const draft = blank(category);
  const kind = kindOf(category);
  const known = Object.fromEntries(Object.entries(fields).filter(([name]) => kind.parts.some((p) => p[0] === name)));
  draft.rows = [];
  // The names of the programs, and what else this kind is about.
  for (const [name, , example, how] of kind.parts) {
    const value = name.endsWith("CommandLine") && known[name] ? reusable(known[name]) : oneLine(known[name]);
    if (!value || draft.rows.length === 3 || ["ParentCommandLine", "AncestorImages", "IntegrityLevel", "User", "Description", "Company", "Product", "OriginalFileName"].includes(name)) continue;
    draft.rows.push(how === "ends" && example.includes("\\") && value.includes("\\") ? cond(name, "ends", `\\${fileName(value)}`) : cond(name, how, value));
  }
  if (!draft.rows.length) draft.rows = blank(category).rows;
  draft.title = "";
  draft.catch = [known];
  return draft;
}

// --- the page

async function makerView(view) {
  const address = location.hash;
  const [, what, first, second] = address.split("/");
  const [attack, overview] = await Promise.all([api("/api/attack"), api("/api/overview")]);
  const blind = overview.machines.map((m) => m.status?.blind).filter(Array.isArray);
  // Only kinds that some rule asks for are named there.
  const unseen = (id) => blind.length > 0 && blind.every((b) => b.includes(id));

  if (what === "edit") {
    const id = decodeURIComponent(first ?? "");
    // Somebody may have changed it in the meantime.
    const own = await api(`/api/maker/${encodeURIComponent(id)}`);
    if (location.hash !== address) return;
    if (work && !work.editing) waitingRule = work;
    if (work?.editing?.id !== id || work.editing.stored !== own.text) {
      // A rule that opens in the form may be written a little differently there.
      work = { ...begin(own.draft ?? undefined), mode: own.draft ? "form" : "text", text: own.text, editing: { id, file: own.file, mode: own.mode, stored: own.text, text: own.text, settled: !own.draft } };
      if (own.draft) work.draft.id = id;
    }
  } else {
    if (work?.editing) work = null;
    work ??= waitingRule;
    waitingRule = null;
    if (first === "alert") {
      const draft = await draftFromAlert(Number(second));
      if (location.hash !== address) return;
      const yes = await giveUp(work);
      if (location.hash !== address) return;
      if (yes) work = begin(draft);
      // Going back to this page must not begin anew.
      history.replaceState(null, "", "#rules/new");
    }
    work ??= begin();
  }
  const ours = work;
  const gone = () => work !== ours;

  let result = null;
  let past = null;
  let turn = 0;
  let waiting;
  const steps = el("div", { class: "steps-list" });
  const aside = el("aside", { class: "panel outcome", "aria-label": "The rule so far" });
  const samples = el("div");
  const tried = el("div", { "aria-live": "polite" });
  const textProblem = el("p", { class: "error", role: "alert" });

  const ask = (withPast) => api("/api/maker/try", { ...(work.mode === "form" ? { draft: work.draft } : { text: work.text }), past: withPast });
  const attempt = async (withPast) => {
    if (gone()) return;
    const mine = ++turn;
    let answer;
    try {
      answer = await ask(withPast);
    } catch (error) {
      if (error.status === 401) return start();
      answer = { problem: error.message, unfinished: true };
    }
    if (mine !== turn || gone()) return;
    result = answer;
    if (work.editing && work.mode === "form" && !work.editing.settled) Object.assign(work.editing, { settled: true, text: answer.text ?? work.editing.text });
    if (withPast) past = answer.past ?? null;
    drawOutcome();
    drawVerdicts();
    // What machines told takes longer, so only after a pause in typing.
    if (!withPast && !answer.problem) waiting = setTimeout(() => attempt(true), 900);
  };
  const changed = () => {
    clearTimeout(waiting);
    past = null;
    waiting = setTimeout(() => attempt(false), 300);
  };

  // --- step 1

  const step = (n, title, help, ...content) => el("section", { class: "panel step", "aria-label": title },
    el("h2", {}, el("span", { class: "number", "aria-hidden": "true" }, n), title), help && el("p", { class: "dim" }, help), content);

  const pickKind = (id) => {
    if (id === work.draft.category) return;
    const old = work.draft;
    const kind = kindOf(id);
    const fits = (r) => kind.parts.some((p) => p[0] === r.field);
    // What the new kind has as well stays.
    const rows = old.rows.filter((r) => fits(r) && r.values.some((v) => v.trim()));
    work.draft = { ...old, category: id, rows: rows.length ? rows : blank(id).rows, unless: old.unless.filter(fits), catch: [], pass: [] };
    drawSteps();
    changed();
  };
  let moreKinds = kindOf(work.draft.category).more === true;
  const kindCard = (k) => el("button", { type: "button", class: "kind", "aria-pressed": String(work.draft.category === k.id), onclick: () => pickKind(k.id) },
    el("strong", {}, k.name), el("span", { class: "dim" }, k.about),
    k.sysmon ? el("span", { class: "medium" }, "Needs Sysmon on the machine") : unseen(k.id) && el("span", { class: "medium" }, "No machine records this yet"));
  const stepKind = () => {
    const current = KINDS.some((k) => k.id === work.draft.category) ? [] : [kindOf(work.draft.category)];
    return step(1, "What should it watch?", null,
      el("div", { class: "kinds", role: "group", "aria-label": "Kind of event" }, [...current, ...KINDS.filter((k) => !k.more || moreKinds)].map(kindCard)),
      !moreKinds && el("button", { type: "button", class: "plain", onclick: () => { moreKinds = true; drawSteps(); } }, "Show Windows logs and Sysmon, too"));
  };

  // --- step 2

  const editor = (list, r, i, least) => {
    const kind = kindOf(work.draft.category);
    const known = Object.fromEntries(kind.parts.map(([name, label]) => [name, label]));
    if (!known[r.field]) known[r.field] = r.field;
    const [, , example, best] = partOf(kind, r.field);
    const hint = el("p", { class: "hint" });
    const mark = el("span", { class: "tick", "data-row": i });
    const say = () => { hint.textContent = advice(kind, r); hint.hidden = !hint.textContent; };
    const values = el("textarea", { class: "values", rows: Math.min(8, Math.max(1, r.values.length)), spellcheck: "false", "aria-label": "Texts, one on each line", placeholder: best === "ends" && example.includes("\\") ? `\\${fileName(example)}` : example,
      oninput: () => { r.values = values.value.split("\n"); values.rows = Math.min(8, Math.max(1, r.values.length)); say(); changed(); },
      onchange: () => { if (tidyRegistry(r)) { drawSteps(); changed(); } } });
    values.value = r.values.join("\n");
    say();
    return el("div", { class: "rule-row" },
      mark,
      choice(r.field, known, (v) => { r.field = v; r.how = partOf(kind, v)[3]; drawSteps(); changed(); }, "Part of the event"),
      choice(r.how, MAKER_HOWS, (v) => { r.how = v; say(); changed(); }, "Comparison"),
      values,
      el("button", { type: "button", class: "plain", "aria-label": "Remove condition", disabled: list.length <= least, onclick: () => { list.splice(i, 1); drawSteps(); changed(); } }, "✕"),
      hint);
  };
  const addRow = (list) => () => {
    const kind = kindOf(work.draft.category);
    // The first part that no condition is about yet.
    const [field, , , how] = kind.parts.find((p) => ![...work.draft.rows, ...work.draft.unless].some((r) => r.field === p[0])) ?? kind.parts[0];
    list.push(cond(field, how, ""));
    drawSteps();
    changed();
    const boxes = steps.querySelectorAll(list === work.draft.rows ? ".must textarea" : ".unless textarea");
    boxes[boxes.length - 1]?.focus();
  };
  const stepRows = () => {
    const d = work.draft;
    return step(2, "When should it fire?", "Several texts in one box, one on each line, mean “one of these”. Upper and lower case do not matter.",
      el("div", { class: "must" },
        el("div", { class: "inline join" }, "When", choice(d.join, JOINS, (v) => { d.join = v; changed(); }, "How the conditions join")),
        d.rows.map((r, i) => editor(d.rows, r, i, 1)),
        el("button", { type: "button", class: "start", onclick: addRow(d.rows) }, "Add a condition")),
      el("div", { class: "unless" },
        el("h3", {}, "But not when"),
        d.unless.length > 0 ? el("p", { class: "dim" }, "One of these is enough to stay silent.") : el("p", { class: "dim" }, "For harmless cases you know, such as your own backup program."),
        d.unless.map((r, i) => editor(d.unless, r, i, 0)),
        el("button", { type: "button", class: "start", onclick: addRow(d.unless) }, "Add a harmless case")));
  };

  // --- step 3

  const stepAbout = () => {
    const d = work.draft;
    const input = (tag, props, value, set) => {
      const box = el(tag, { ...props, oninput: () => { set(box.value); changed(); } });
      box.value = value;
      return box;
    };
    const names = attack.names;
    const known = el("datalist", { id: "techniques" }, Object.entries(names).map(([id, name]) => el("option", { value: `${id} ${name}` })));
    const pick = el("input", { list: "techniques", "aria-label": "Attack technique", placeholder: "Type a number or a word, such as T1059 or PowerShell", autocomplete: "off",
      onchange: () => {
        const id = pick.value.trim().split(" ")[0].toUpperCase();
        if (!Object.hasOwn(names, id)) return;
        if (!d.techniques.includes(id)) d.techniques.push(id);
        drawSteps();
        changed();
        steps.querySelector("[list=techniques]")?.focus();
      } });
    return step(3, "What is it called, and how serious is it?", null,
      el("label", {}, "Name, as it should stand in the alert", input("input", { maxlength: 200, placeholder: "For example: Office program starts a command shell" }, d.title, (v) => { d.title = v; })),
      el("div", { class: "levels", role: "group", "aria-label": "Level" }, [...LEVELS].reverse().map((level) =>
        el("button", { type: "button", class: "kind", "aria-pressed": String(d.level === level), onclick: () => { d.level = level; drawSteps(); changed(); } },
          levelLabel({ level }), el("span", { class: "dim" }, LEVEL_MEANS[level])))),
      el("label", {}, "What it finds and what to do then (optional)", input("textarea", { maxlength: 4000 }, d.description, (v) => { d.description = v; })),
      el("div", { class: "techniques" },
        el("label", {}, "Attack technique (optional). It puts the rule into the ATT&CK matrix.", pick), known,
        el("div", { class: "tags" }, d.techniques.map((id) => el("span", { class: "chip" }, `${id} ${names[id] ?? ""}`,
          el("button", { type: "button", class: "plain", "aria-label": `Remove ${id}`, onclick: () => { d.techniques = d.techniques.filter((t) => t !== id); drawSteps(); changed(); } }, "✕"))))),
      el("label", {}, "Known harmless causes, one on each line (optional)", input("textarea", { maxlength: 4000 }, d.harmless.join("\n"), (v) => { d.harmless = v.split("\n"); })));
  };

  // --- step 4

  const sampleCard = (list, sample, i, wanted) => {
    const d = work.draft;
    const kind = kindOf(d.category);
    const used = [...d.rows, ...d.unless].filter((r) => r.values.some((v) => v.trim())).map((r) => r.field);
    const names = [...new Set([...used, ...Object.keys(sample)])];
    if (!names.length) names.push(kind.parts[0][0]);
    const looked = (name) => used.includes(name) || !used.length;
    const line = (name) => {
      const [, label, example] = partOf(kind, name);
      const box = el("input", { spellcheck: "false", placeholder: example.split("\n")[0], oninput: () => { if (box.value) sample[name] = box.value; else delete sample[name]; changed(); } });
      box.value = sample[name] ?? "";
      return el("label", {}, label, box);
    };
    const others = Object.fromEntries([["", "Add a detail…"], ...kind.parts.filter((p) => !names.includes(p[0])).map(([name, label]) => [name, label])]);
    return el("div", { class: "card sample" },
      el("div", { class: "headed" }, el("strong", { class: "verdict", "data-list": wanted ? "catch" : "pass", "data-at": i }, "…"),
        el("button", { type: "button", class: "plain small", onclick: () => { list.splice(i, 1); drawSamples(); changed(); } }, "Remove")),
      names.filter(looked).map(line),
      names.some((n) => !looked(n)) && el("details", {}, el("summary", {}, `${names.filter((n) => !looked(n)).length} more, which no condition looks at`), el("div", { class: "further" }, names.filter((n) => !looked(n)).map(line))),
      Object.keys(others).length > 1 && choice("", others, (v) => { sample[v] = partOf(kind, v)[2]; drawSamples(); changed(); }, "Add a detail"));
  };
  const drawSamples = () => {
    const d = work.draft;
    const add = (list, sample) => () => { list.push(sample()); drawSamples(); changed(); };
    // Ordinary values of what the rule looks at.
    const usual = () => Object.fromEntries([...new Set([...d.rows, ...d.unless].map((r) => r.field))].map((name) => [name, partOf(kindOf(d.category), name)[2]]));
    keepingFocus(samples, () => samples.replaceChildren(
      el("div", { class: "both" },
        el("div", {}, el("h3", {}, "It must catch this"),
          d.catch.map((s, i) => sampleCard(d.catch, s, i, true)),
          el("div", { class: "actions" },
            el("button", { type: "button", onclick: run(() => alertPicker((sample) => { d.catch.push(sample); drawSamples(); changed(); }, d.category)) }, "Take it from an alert…"),
            el("button", { type: "button", onclick: add(d.catch, () => suggested(d)) }, "Suggest one"))),
        el("div", {}, el("h3", {}, "It must stay silent here"),
          d.pass.map((s, i) => sampleCard(d.pass, s, i, false)),
          el("div", { class: "actions" }, el("button", { type: "button", onclick: add(d.pass, usual) }, "Add something harmless"))))));
    drawVerdicts();
  };
  const stepTry = () => step(4, "Does it work?",
    work.mode === "form" ? "Examples stay with the rule, and PIDboss checks them again whenever it changes. A suggested example only shows that the rule says what you mean. A real one from an alert shows more." : "Examples belong under “tests” in the text, with “match” and “ignore”.",
    work.mode === "form" && samples, tried);

  // --- the outcome

  const drawVerdicts = () => {
    for (const box of samples.querySelectorAll(".verdict")) {
      const catching = box.dataset.list === "catch";
      const v = result?.[box.dataset.list]?.[Number(box.dataset.at)];
      const right = v && v.matches === catching;
      box.className = `verdict ${!v || v.empty ? "dim" : right ? "good" : "critical"}`;
      const kind = kindOf(work.draft.category);
      const label = (r) => `${partOf(kind, r.field)[1]} ${MAKER_HOWS[r.how]} …`;
      const missing = v && catching && !v.matches ? [
        ...work.draft.rows.filter((_, i) => v.rows?.[i] === false).map((r) => `not true: ${label(r)}`),
        ...work.draft.unless.filter((_, i) => v.unless?.[i] === true).map((r) => `counts as harmless: ${label(r)}`),
      ] : [];
      box.textContent = !v ? "Not tried yet" : v.empty ? "Fill in at least one line" : right ? (catching ? "✓ Caught" : "✓ Silent") : catching ? `✗ Not caught${missing.length ? `, ${missing.join("; ")}` : ""}` : "✗ It fires here, too";
    }
    // The same at the conditions themselves, for the first example.
    const seen = result?.catch?.find((v) => !v.empty);
    for (const [place, name] of [[".must", "rows"], [".unless", "unless"]]) {
      for (const tick of steps.querySelectorAll(`${place} .tick`)) {
        const holds = seen?.[name]?.[Number(tick.dataset.row)];
        const wanted = name === "rows";
        tick.className = `tick ${holds == null ? "" : holds === wanted ? "good" : wanted && work.draft.join === "any" ? "dim" : "critical"}`;
        tick.textContent = holds == null ? "" : holds ? "✓" : "✗";
        tick.title = holds == null ? "" : `${holds ? "True" : "Not true"} for your first example`;
      }
    }
    drawTried();
  };

  const hitList = (hits, line) => el("ul", { class: "examples" }, hits.map(line));
  const drawTried = () => {
    if (!result || result.unfinished || result.problem || !result.harmless) return void tried.replaceChildren();
    const { harmless, attacks, counts } = result;
    // One event is not an alert yet for a rule that counts.
    const would = counts ? "have counted" : "have fired";
    const known = (h) => el("li", { title: h.why.join("\n") }, `${h.title} · ${h.why.join(", ")}`);
    const report = [
      counts && el("p", {}, `This rule counts. It alarms only for ${counts}. What follows is about the single events that it counts.`),
      el("h3", {}, "On examples that came with other rules"),
    ];
    if (!harmless.looked && !attacks.looked) report.push(el("p", { class: "dim" }, "There are none of this kind."));
    else {
      report.push(
        el("p", { class: harmless.count ? "high" : "good" }, harmless.count
          ? `${counts ? "Counts" : "Fires on"} ${harmless.count} of ${plural(harmless.looked, "harmless example")}. Look whether a condition is too loose:`
          : `Stays silent on all ${plural(harmless.looked, "harmless example")}.`),
        harmless.count > 0 && hitList(harmless.hits, known),
        el("p", { class: "dim" }, `${counts ? "Counts" : "Fires on"} ${attacks.count} of ${plural(attacks.looked, "attack example")}.${attacks.count ? "" : " That is fine: those rules look for other things."}`),
        attacks.count > 0 && el("details", {}, el("summary", {}, "Show which"), hitList(attacks.hits, known)));
    }
    report.push(el("h3", {}, "On what your machines told so far"));
    if (!past) report.push(el("p", { class: "dim" }, "Looking…"));
    else if (!past.kept) report.push(el("p", { class: "dim" }, "The server keeps nothing that this rule could be tried on. “Watch only” will show how often it fires."));
    else {
      const nothing = past.unknown ? null : el("p", { class: "dim" }, "Nothing of this kind is kept yet.");
      report.push(
        !past.looked ? nothing : el("p", { class: past.count ? "" : "dim" }, past.count
          ? `Would ${would} ${plural(past.count, "time")} in ${plural(past.looked, past.partly ? "event" : "program start")}${past.oldest ? ` since ${new Date(past.oldest).toLocaleDateString()}` : ""}. If these are harmless, narrow the rule or add them under “But not when”.`
          : `Would not ${would} in ${plural(past.looked, past.partly ? "event" : "program start")}${past.oldest ? ` since ${new Date(past.oldest).toLocaleDateString()}` : ""}.`),
        past.hits.length > 0 && el("div", { class: "list past" }, past.hits.map((h) => el(h.alert ? "a" : "div", { class: "row", href: h.alert ? `#alert/${h.alert}` : null, title: h.why.join("\n") },
          el("span", {}, `${h.count} ×`), el("span", {}, programName(h.image), h.what && el("span", { class: "dim" }, ` → ${h.what}`)), el("span", { class: "dim" }, `${h.machine}, ${ago(h.last, Date.now())}`),
          el("span", { class: "sub" }, h.command_line || h.image)))),
        past.unknown > 0 && el("p", { class: "dim" }, `${plural(past.unknown, past.looked ? "other" : past.partly ? "event" : "program start")} cannot be judged, because the server does not know enough about ${past.unknown === 1 ? "it" : "them"}.`),
        past.cut && el("p", { class: "dim" }, "There was more than fits into a few seconds. The oldest were left out."),
        el("p", { class: "dim" }, `The server only knows ${past.partly ? "the latest things that programs around earlier alerts did" : "the programs around earlier alerts"}, not everything that ran. So start with “watch only”.`));
    }
    tried.replaceChildren(...report.flat().filter(Boolean));
  };

  const inWords = (r, kind) => {
    const values = r.values.filter((v) => v.trim());
    if (!values.length) return null;
    const text = values.slice(0, 6).flatMap((v, i) => [i > 0 && (r.how === "every" ? " and " : " or "), el("code", {}, v.length > 90 ? `${v.slice(0, 80)}…` : v)]);
    return el("li", {}, el("strong", {}, partOf(kind, r.field)[1]), ` ${MAKER_HOWS[r.how]} `, text, values.length > 6 && ` or ${values.length - 6} more`);
  };

  const wrong = () => ["catch", "pass"].flatMap((list) => (result?.[list] ?? []).filter((v) => !v.empty && v.matches !== (list === "catch")));
  let saving = false;
  const save = run(async () => {
    if (saving) return;
    saving = true;
    let answer;
    try {
      clearTimeout(waiting);
      // What is on the screen, not what was tried a moment ago.
      await attempt(false);
      clearTimeout(waiting);
      if (gone() || result.problem || wrong().length) return;
      answer = await api("/api/own", { files: [{ name: work.editing?.file ?? "made here.yml", text: result.text }], mode: work.start, note: work.note });
    } finally {
      saving = false;
      if (!gone()) drawOutcome();
    }
    if (gone()) return;
    work = null;
    Object.assign(ruleFilter, { mode: "", level: "", source: OWN, fired: "", search: "" });
    ruleSelected = answer.rules[0];
    location.hash = "rules";
  });

  // These stay while the rest is drawn again, so that nobody loses their place.
  const noteBox = el("input", { maxlength: 500, placeholder: "Why? (optional, shown in the history)", oninput: () => { work.note = noteBox.value; } });
  noteBox.value = work.note;
  const saveButton = el("button", { type: "button", class: "main", onclick: save });
  const cancel = async () => {
    if (work.editing) { work = null; location.hash = "rules"; return; }
    if (!(await giveUp(work))) return;
    work = null;
    await show();
  };
  const [wordsBox, todoBox, textBox] = [el("div"), el("div"), el("div")];
  const sameNote = el("p", { class: "dim" }, "Nothing has changed yet.");
  aside.append(...[
    el("h2", {}, "The rule so far"), wordsBox, todoBox,
    !work.editing && el("label", {}, "Start it as", choice(work.start, { quiet: "Watch only: record matches, no alerts (recommended)", on: "On: raise alerts at once", off: "Off" }, (v) => { work.start = v; drawOutcome(); }, "Start it as")),
    el("label", {}, "Note", noteBox),
    el("div", { class: "actions" }, saveButton, el("button", { type: "button", class: "plain", onclick: run(cancel) }, work.editing ? "Cancel" : "Start over")),
    sameNote, textBox,
  ].filter(Boolean));
  const THEN = { quiet: "then record it, without an alert, as ", on: "then raise an alert: ", off: "then do nothing, because the rule is off. Its level: " };

  const drawOutcome = () => {
    const d = work.draft;
    const kind = kindOf(d.category);
    const problem = result?.problem;
    const named = work.mode === "text" || d.title.trim();
    const failing = wrong().length;
    const examples = work.mode === "form" ? d.catch.filter((s) => Object.keys(s).length).length : 1;
    const same = work.editing && result?.text === work.editing.text;
    const ready = result && !problem && !failing && named && !same;
    const todo = [
      problem && !result.unfinished && el("p", { class: "note bad" }, problem),
      result?.unfinished && el("p", { class: "note" }, problem),
      ...(result?.hints ?? []).map((h) => el("p", { class: "note" }, h)),
      !problem && !named && el("p", { class: "note" }, "It still needs a name (step 3)."),
      failing > 0 && el("p", { class: "note bad" }, `${plural(failing, "example")} ${failing === 1 ? "is" : "are"} not as it should be (step 4).`),
      result && !problem && result.replaces && result.id !== work.editing?.id && el("p", { class: "note bad" }, "You already have a rule with this id. Saving puts this one in its place, which stays on, watch only or off as it is. Remove the line with the id to add a new rule."),
      work.editing && result && !problem && !result.replaces && el("p", { class: "note" }, "The id is a different one now, so this adds a second rule and leaves the first as it is."),
      ready && !examples && el("p", { class: "note" }, "You have not given an example that it must catch (step 4). It is not needed, but it finds mistakes."),
    ].filter(Boolean);
    textProblem.textContent = work.mode === "text" && problem ? problem : "";
    // Only what changed, so that nobody loses their place.
    const words = work.mode === "form" && [
      el("p", {}, "When ", el("strong", {}, kind.say), d.rows.length > 1 ? ` and ${JOINS[d.join]}:` : " and this is true:"),
      el("ul", { class: "words" }, d.rows.map((r) => inWords(r, kind)).filter(Boolean)),
      d.unless.some((r) => r.values.some((v) => v.trim())) && [el("p", {}, "but not when:"), el("ul", { class: "words" }, d.unless.map((r) => inWords(r, kind)).filter(Boolean))],
      el("p", { class: "inline" }, THEN[work.editing?.mode ?? work.start], levelLabel({ level: d.level })),
    ];
    wordsBox.replaceChildren(...[words].flat(3).filter(Boolean));
    todoBox.replaceChildren(...todo);
    saveButton.disabled = !ready || saving;
    saveButton.textContent = saving ? "Saving…" : work.editing ? "Save the change" : result?.replaces ? "Replace the rule" : "Add the rule";
    sameNote.hidden = !same;
    const open = textBox.querySelector("details")?.open;
    keepingFocus(textBox, () => textBox.replaceChildren(...[work.mode === "form" && result?.text && el("details", { open }, el("summary", {}, "As text (Sigma)"), el("pre", {}, result.text), el("div", { class: "actions" }, copyButton(result.text),
      el("button", { type: "button", onclick: () => { Object.assign(work, { mode: "text", text: result.text }); drawSteps(); changed(); } }, "Go on as text")))].filter(Boolean)));
    const back = steps.querySelector(".back-to-form");
    if (back) back.disabled = !result?.draft;
  };

  const stepText = () => {
    const box = el("textarea", { class: "paste whole", spellcheck: "false", "aria-label": "Rule text", oninput: () => { work.text = box.value; changed(); } });
    box.value = work.text;
    return el("section", { class: "panel step" }, el("h2", {}, "The rule as text"),
      el("p", { class: "dim" }, "In the Sigma format. Here a rule can say more than the form can, such as regular expressions."),
      box, textProblem,
      el("div", { class: "actions" }, el("button", { type: "button", class: "back-to-form", disabled: true, title: "Works as long as the form can say all that the rule does.", onclick: () => {
        const draft = result.draft;
        Object.assign(work, { mode: "form", draft: { ...draft, id: work.editing?.id ?? draft.id } });
        drawSteps();
        changed();
      } }, "Back to the form")));
  };

  const drawSteps = () => keepingFocus(steps, () => {
    drawSamples();
    steps.replaceChildren(...(work.mode === "form" ? [stepKind(), stepRows(), stepAbout(), stepTry()] : [stepText(), stepTry()]));
    drawVerdicts();
  });

  drawSteps();
  drawOutcome();
  await attempt(false);
  view.classList.add("wide");
  view.append(
    el("div", { class: "crumbs" }, el("a", { href: "#rules" }, "← Rulesets")),
    el("div", { class: "bar" },
      el("h1", { class: "grow spaced" }, work.editing ? "Change your rule" : "Make a rule"),
      !work.editing && work.mode === "form" && el("label", {}, "Begin with", choice("", { "": "An example…", ...Object.fromEntries(Object.entries(EXAMPLES).map(([key, e]) => [key, e.name])) }, async (key) => { if (await giveUp(work)) work = begin(EXAMPLES[key].draft); show().catch(showError); }, "Begin with")),
      !work.editing && el("button", { onclick: run(() => alertPicker(null)) }, "Begin with an alert…")),
    el("div", { class: "maker" }, steps, aside));
}

/// Real events for examples: those that raised an alert lately.
async function alertPicker(take, category) {
  const list = await api("/api/alerts");
  const usable = list.filter((a) => a.body.kind !== "incident" && (a.body.image || a.body.why?.length));
  const now = Date.now();
  dialog(
    el("h1", {}, take ? "Take an example from an alert" : "Begin with an alert"),
    el("p", { class: "dim" }, take ? "What the alert says about the event is filled in. Remove what does not matter." : "The conditions and an example are filled in from it. You can change everything."),
    el("div", { class: "list pick" }, usable.length
      ? usable.slice(0, 60).map((a) => row(a, now, run(async () => {
        if (!take) {
          $("dialog").close();
          location.hash = `rules/new/alert/${a.id}`;
          return;
        }
        const { alert, story } = await api(`/api/alerts/${a.id}`);
        const kind = kindOf(category);
        const fields = Object.entries(fromAlert(alert.body, story)).filter(([name]) => kind.parts.some((p) => p[0] === name));
        $("dialog").close();
        take(Object.fromEntries(fields));
      })))
      : el("p", { class: "empty" }, "There are no alerts yet.")),
    el("div", { class: "actions" }, el("button", { onclick: () => $("dialog").close() }, "Cancel")));
}
