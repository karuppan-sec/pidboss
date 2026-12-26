"use strict";

// How Windows 10 and 11 start their own programs, to compare an alert with.
// The facts follow Microsoft's documentation and well-known references for
// investigators, in our own words; see SOURCES.
//
// "by" is what starts it, for drawing. "parents" is every starter that is
// normal; without it, the starter says little. "gone" means that the starter
// has ended by the time anyone looks, so tools show none.

const SYSTEM32 = "C:\\Windows\\System32\\";

const NORMAL = [
  { name: "System", by: null, path: null, user: "SYSTEM", count: "One, always process 4", when: "At boot", what: "The kernel and its drivers. It is no program file." },
  { name: "Registry", by: "System", path: null, user: "SYSTEM", count: "One", when: "At boot", what: "Holds the registry in memory. It is no program file." },
  { name: "smss.exe", by: "System", parents: ["system", "smss.exe"], user: "SYSTEM", count: "One stays. A copy per session ends at once", when: "Within seconds of boot", what: "Session manager. Its copies set up session 0 for services and one session per sign-in." },
  { name: "csrss.exe", by: "smss.exe", parents: ["smss.exe"], gone: true, user: "SYSTEM", count: "One per session, so two or more", when: "Within seconds of boot, and at sign-in", what: "Runs the user side of the Windows subsystem." },
  { name: "wininit.exe", by: "smss.exe", parents: ["smss.exe"], gone: true, user: "SYSTEM", count: "One", when: "Within seconds of boot", what: "Starts the service manager and the sign-in authority." },
  { name: "winlogon.exe", by: "smss.exe", parents: ["smss.exe"], gone: true, user: "SYSTEM", count: "One per signed-in session", when: "At boot, and at sign-in", what: "Handles signing in, locking and signing out." },
  { name: "services.exe", by: "wininit.exe", parents: ["wininit.exe"], user: "SYSTEM", count: "One", when: "Within seconds of boot", what: "Service manager. Starts and stops every Windows service." },
  { name: "lsass.exe", by: "wininit.exe", parents: ["wininit.exe"], user: "SYSTEM", count: "One. It hardly ever starts anything", when: "Within seconds of boot", what: "Checks passwords and keeps sign-in secrets in memory, so attackers read it or imitate its name." },
  { name: "lsaiso.exe", by: "wininit.exe", parents: ["wininit.exe"], user: "SYSTEM", count: "None or one", when: "Within seconds of boot", what: "Keeps sign-in secrets apart, if Credential Guard is on." },
  { name: "svchost.exe", by: "services.exe", parents: ["services.exe"], user: "SYSTEM, NETWORK SERVICE, LOCAL SERVICE or a user", count: "Many", when: "At boot and later", what: "Runs Windows services. Its command line has “-k” and a group name." },
  { name: "spoolsv.exe", by: "services.exe", parents: ["services.exe"], user: "SYSTEM", count: "One", when: "At boot", what: "Print service. It rarely has reason to start other programs." },
  { name: "MsMpEng.exe", by: "services.exe", parents: ["services.exe"], elsewhere: true, user: "SYSTEM", count: "One", when: "At boot", what: "Microsoft Defender. It runs from Defender's own folder." },
  { name: "SearchIndexer.exe", by: "services.exe", parents: ["services.exe"], user: "SYSTEM", count: "One", when: "Shortly after boot", what: "Keeps the search index." },
  { name: "taskhostw.exe", by: "svchost.exe", parents: ["svchost.exe"], user: "The user or a service account", count: "One or more", when: "Any time", what: "Runs scheduled tasks that are libraries." },
  { name: "RuntimeBroker.exe", by: "svchost.exe", parents: ["svchost.exe"], user: "The user", count: "One or more", when: "Any time", what: "Checks what Store apps are allowed to do." },
  { name: "sihost.exe", by: "svchost.exe", parents: ["svchost.exe"], user: "The user", count: "One per signed-in user", when: "At sign-in", what: "Runs parts of the desktop, such as notifications." },
  { name: "dllhost.exe", by: "svchost.exe", parents: ["svchost.exe", "services.exe"], user: "Varies", count: "None or more, short-lived", when: "Any time", what: "Runs COM components in a process of their own." },
  { name: "WmiPrvSE.exe", by: "svchost.exe", parents: ["svchost.exe"], path: SYSTEM32 + "wbem\\WmiPrvSE.exe", user: "A service account", count: "None or more", when: "Any time", what: "Carries out WMI requests. A shell below it often means a command came from another machine." },
  { name: "userinit.exe", by: "winlogon.exe", parents: ["winlogon.exe"], user: "The user", count: "Ends after a moment", when: "At sign-in", what: "Prepares the user's session and starts the desktop." },
  { name: "dwm.exe", by: "winlogon.exe", parents: ["winlogon.exe"], user: "Its own DWM account", count: "One per session", when: "At sign-in", what: "Draws the windows on screen." },
  { name: "LogonUI.exe", by: "winlogon.exe", parents: ["winlogon.exe"], user: "SYSTEM", count: "While the lock screen shows", when: "When locked", what: "Shows the sign-in screen." },
  { name: "explorer.exe", by: "userinit.exe", parents: ["userinit.exe", "winlogon.exe", "svchost.exe", "explorer.exe", "taskmgr.exe", "sihost.exe"], gone: true, path: "C:\\Windows\\explorer.exe", user: "The user", count: "One or more per signed-in user", when: "At sign-in", what: "The desktop and file windows. Whatever a user opens by hand starts below it." },
  { name: "Programs the user opens", by: "explorer.exe", path: null, group: true, user: "The user", count: "Any", when: "Any time", what: "Browsers, Office and so on. A shell below one of these deserves a look." },
];

const SOURCES = [
  ["13Cubed (Windows process genealogy, in its downloads)", "https://www.13cubed.com/downloads/"],
  ["SANS Hunt Evil poster", "https://www.sans.org/posters/hunt-evil"],
  ["Microsoft: Windows Internals", "https://learn.microsoft.com/en-us/sysinternals/resources/windows-internals"],
];

const BY_NAME = new Map(NORMAL.map((n) => [n.name.toLowerCase(), n]));
const normalPath = (n) => n.path === undefined ? SYSTEM32 + n.name : n.path;
const OFFICE = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "mspub.exe"];
const SHELLS = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "bash.exe", "wsl.exe"];
const SERVERS = ["w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "sqlservr.exe", "php-cgi.exe", "wmiprvse.exe", "wsmprovhost.exe", "winrshost.exe", "psexesvc.exe"];

/// Compares one process with how Windows normally does it. Each finding is
/// { ok, text }. An empty list means there is nothing to compare with.
function compareWithNormal(image, parentImage) {
  const findings = [];
  const base = (path) => (path ?? "").split("\\").pop().toLowerCase();
  const name = base(image);
  const parent = base(parentImage);
  const known = BY_NAME.get(name);
  if (known) {
    const path = normalPath(known);
    if (path && !known.elsewhere && image.includes("\\")) {
      const right = image.toLowerCase() === path.toLowerCase();
      findings.push({ ok: right, text: right ? "Runs from its usual folder." : `Runs from ${image}. The real one is ${path}.` });
    }
    if (known.parents && parent) {
      const right = known.parents.includes(parent);
      findings.push({ ok: right, text: right ? `Started by ${parent}, as usual.` : `Started by ${parent}. Normally that is ${known.parents[0]}.` });
    } else if (known.gone && !parent) {
      findings.push({ ok: true, text: "What started it is unknown, which is normal: it ends right away." });
    }
  }
  if (parent === "lsass.exe") findings.push({ ok: false, text: "lsass.exe hardly ever starts programs." });
  if (SHELLS.includes(name)) {
    if (OFFICE.includes(parent)) findings.push({ ok: false, text: `An Office program (${parent}) started a command tool. Documents with malicious macros do that.` });
    if (SERVERS.includes(parent)) findings.push({ ok: false, text: `${parent} works on behalf of other machines, and it started a command tool. Check who asked for it.` });
  }
  if (/^[a-z]:\\(users\\[^\\]+\\(appdata\\local\\temp|downloads|desktop)|windows\\temp|programdata|users\\public|temp|perflogs|\$recycle\.bin)\\/i.test(image)) {
    findings.push({ ok: false, text: "Runs from a folder that any program can write to." });
  }
  return findings;
}
