# PIDboss

**Watches every process on the floor and calls out the cheats.**

A small, self-hosted EDR (endpoint detection and response) for Windows, with
a small server and web portal for several machines.

> **Alpha.** An experiment, not a replacement for antivirus or a commercial EDR.
> It warns, and acts only when you click. Expect false alarms: most of the public rules have not
> been tuned for real PCs yet. Commands, files and settings may change. Try it on a
> machine you can afford to have trouble with, and read [Known limits](#known-limits).

It watches programs, network, files,
registry and Windows' event logs live, or reads recorded events and saved logs. It rebuilds
the process tree, applies detection rules and prints alerts that explain
themselves. It needs no driver.

By itself it changes nothing on the machine. From an alert in the portal, you can stop
the program, quarantine its file or cut the machine off the network. See
[Investigate and respond](#investigate-and-respond).

## 4,801 detection rules from 8 sources

PIDboss stands on the work of people who share their detections. Every rule keeps its
author's name, and every alert shows it.

| Source | On by default | In trial | What it brings | Licence |
|---|---:|---:|---|---|
| **[SigmaHQ](https://github.com/SigmaHQ/sigma)** | 2,349 | 524 | The main community collection of Sigma rules | DRL 1.1 |
| **[Splunk Security Content](https://github.com/splunk/security_content)** | 447 | 538 | Splunk's searches, converted to Sigma by PIDboss | Apache-2.0 |
| **[Microsoft Sentinel](https://github.com/Azure/Azure-Sentinel)** | 10 | 359 | Microsoft's hunting and alert queries, converted to Sigma by PIDboss | MIT |
| **[mdecrevoisier](https://github.com/mdecrevoisier/SIGMA-detection-rules)** | 31 | 183 | Windows and Active Directory attacks | CC0 1.0 |
| **[Hayabusa](https://github.com/Yamato-Security/hayabusa-rules)** | 3 | 167 | Windows event logs, by Yamato Security | DRL 1.1 |
| **[Joe Security](https://github.com/joesecurity/sigma-rules)** | 8 | 103 | Malware behaviour, from the makers of Joe Sandbox | GPL-3.0 |
| **[tsale](https://github.com/tsale/Sigma_rules)** | 3 | 20 | Rules by Kostas, some with The DFIR Report | GPL-3.0 |
| **PIDboss's own** | 56 | – | Written for this project, each with its own tests | Apache-2.0 |
| **Total** | **2,907** | **1,894** | | |

Rules in trial are noisy, broad or unproven. They are off until you switch them on in
the portal. In 184 of the converted Splunk and Microsoft rules we corrected patterns that
matched ordinary work, and each says what changed. [Credits and licences](rules/NOTICE.md) ·
[How rules are chosen](#rules) · [How well they do](#measured-results)

## Use

There are no ready-made programs yet, so build it with [Rust](https://rustup.rs). The
program itself is still called `edr.exe`, its service `EdrSensor` and the server
`edr-server`.

```powershell
cargo build --release
```

Live monitoring needs a terminal that runs as administrator. First check that it
sees everything on this PC, then start it. Ctrl+C stops it.

```powershell
target\release\edr.exe self-test
```

```powershell
target\release\edr.exe watch
```

`watch --for 60` stops after a minute. `watch --record events.jsonl` also keeps
every event it judged, for tuning with `replay`. Such a file holds private details:
file names, command lines and sites visited.

To see several machines in one place, run the server in `server/` and join it with a
code from its web portal. After that, `watch` reports there as well. `--offline`
keeps a run to this screen.

```powershell
target\release\edr.exe enroll <code>
```

To keep watching without an open window, install it as a Windows service. It starts
with the PC, and Windows restarts it if it ends unasked. The program and rules are
copied to `C:\Program Files\edr`, where only administrators can change them. Run
`install` again to update.

```powershell
target\release\edr.exe install
```

`scripts/update-sensor.ps1` is the safer way to update: it installs the new version
only if its self-test passes, and brings the old one back if the new one does not
keep running. Only a few seconds go unwatched.

`edr uninstall` removes it. `Stop-Service EdrSensor` pauses it, which `watch` and
`self-test` need, because only one can watch at a time. Its messages are in
`C:\ProgramData\edr\service.log`, readable by administrators.

Once a machine has joined, its server decides which rules it runs, how loud they
are, and which matches are known to be harmless. The portal's Rules page changes
that, and machines follow within about 30 seconds. They keep a copy in
`C:\ProgramData\edr` for when the server is away. Until the first answer, and with
a server that was started without rules, the rules folder counts. `--rules <folder>`
always wins.

If the server cannot be reached, up to 10,000 alerts (at most 50 MB) wait in memory and are sent later.
They are lost if `watch` stops before then, and it says how many.

### Investigate and respond

Each alert has a page of its own in the portal. It shows the process tree with everything
that raised an alert, what each process did, a timeline, why the rule fired and what to
check next. **Normal Windows** shows beside it how Windows usually starts its own programs.

| Action | What happens | Undo |
|---|---|---|
| Stop | Ends the process, and what it started if you want. The sensor first checks that it is still the same process, and refuses programs Windows cannot run without | No |
| Quarantine | Moves the file to `C:\ProgramData\edr\quarantine` in a scrambled form that cannot run. Refuses files that belong to Windows, and files over 1 GB | Put back, in the portal |
| Isolate | Blocks all network traffic except to the PIDboss server, also after a restart | Reconnect, in the portal |

Every action needs your confirmation, and the portal's Response page keeps a list. If an
isolated machine cannot reach the server within two minutes, it undoes the isolation by
itself. If the server is gone for good, run `edr release` on the machine as administrator.

Recorded events and Windows logs need no administrator rights:

```powershell
target\release\edr.exe replay tests\fixtures\phishing.jsonl
```

```powershell
target\release\edr.exe scan-log C:\path\to\Security.evtx
```

Add `--json` for machine-readable alerts and `--rules <dir>` for other rules.

If the linker fails with `LNK1104`, the project's path is too long. Move the
project or set `CARGO_TARGET_DIR` to a short folder.

## How it works

| Part | Job |
|---|---|
| `src/live/` | Listens to Windows (ETW) and follows its event logs, drops what no rule needs, completes the rest |
| `src/winlog/` | Turns event log records into events |
| `src/proctree.rs` | Tracks processes, including reused process IDs |
| `src/sigma/` | Loads and matches Sigma rules |
| `src/behavior.rs` | Patterns across many events, such as mass file renaming |
| `src/engine.rs` | Runs everything, removes repeats, groups alerts into incidents |
| `src/story.rs` | Keeps what each suspicious process tree did, for the alert's page |
| `src/respond/` | Stops programs, quarantines files, isolates the machine |
| `src/service.rs` | Installs and runs the Windows service |
| `scripts/` | Updates an installed sensor, with a way back |
| `src/report.rs` | Sends alerts to the server and fetches its decisions about rules |
| `src/policy.rs` | Those decisions: modes, levels and exceptions. Shared with the server |
| `server/` | The server and its web portal |
| `src/bin/rulelab/` | Imports public rules, converts Splunk and Microsoft queries, measures rule quality |

Live monitoring sees two things that Sysmon, the usual source for such rules, does
not: which program really started another when the parent is faked, and which
programs open files that hold passwords.

Log records arrive within about a second and are judged two seconds later, so that
the program behind a script is known by then. What the kernel already reports, such as
program starts, is not taken from the logs a second time.

An incident appears when one process tree collects 100 points. Each ATT&CK
technique counts once, at its highest level: low 10, medium 30, high 60,
critical 100.

## Rules

| Folder | Contents | On by default |
|---|---|---|
| `rules/core` | Written for this project. Every rule carries its own tests | Yes |
| `rules/sigmahq` | Public SigmaHQ rules, medium level and up, that proved quiet | Yes |
| `rules/community` | Rules from other public collections, two of them converted from Splunk and Microsoft queries, that were silent on clean logs and caught a recorded attack | Yes |
| `rules-trial` | Experimental, low-level, hunting and noisy public rules | No |

- A rule that fails its own tests does not load. `edr check-rules` reports it.
- `rules/exceptions.yml` silences known harmless matches. Each needs a reason.
- `rules/demoted.txt` lists public rules moved to trial, with the measured cause.
- The portal can switch any of these on or off, or let a rule only record its
  matches. Trial rules show there why they are off.
- See `rules/NOTICE.md` for credits. Alerts must keep the rule author's name.

To update the public rules, clone SigmaHQ and import into a new folder:

```powershell
target\release\rulelab.exe import <sigma-repo> <new-folder> --demote rules\demoted.txt
```

`rulelab adopt` does the same for any other Sigma collection, leaving out rules
that are already here.

`rulelab convert splunk <repo> <new-folder> --rules rules --rules rules-trial` turns
Splunk's published searches into Sigma rules, and `convert microsoft` does so for
Azure Sentinel's. A query whose meaning Sigma cannot keep, such as one that counts
events, is refused, and `report.tsv` in the new folder says why. `rulelab hits`
then shows which of the new rules fire on which logs, and `rulelab matches` which
rules fire on events you write yourself.

Many of these searches expect an analyst to tune them, so we corrected the loose
ones. Such a rule says why under `changed` and carries its own tests. To convert again
without losing the corrections, add `--keep` with the folder of the present rules. The
program names each corrected rule whose original is different by then.

Then replace `rules/sigmahq` with `<new-folder>/active` and `rules-trial` with
`<new-folder>/trial`, and repeat the measurements below.

## Measured results

Measured on 2026-12-25.

**Attacks**

| Test | Result | What it tells you |
|---|---|---|
| SigmaHQ's own samples | 471 of 473 rules give the expected count | The engine reads Sigma correctly. Not a catch rate: each sample was made for its rule. The other 2 samples hold two matching events, and both are found |
| OTRF Security-Datasets, first look | 85 of 101 (84%), 71 at high or critical | **The fairest catch rate.** No rule in `rules/core` was written from these, though SigmaHQ's authors may have used them |
| The same, after closing gaps | 92 of 101, 75 at high or critical | Flattering: rules were added after seeing the misses |
| EVTX-ATTACK-SAMPLES | First look 199 of 278 (72%), now 242, 195 at high or critical | The 242 is flattering, for the same reason |
| Splunk's attack recordings | 524 of 839 before its rules were converted, 388 at high or critical | A second fair look: none of our rules came from these |
| The same, with the converted rules | 680 of 839, 514 at high or critical | Flattering: the recordings were made to test those rules. It was 688 before we corrected the loose ones |

OTRF counts leave out alerts caused by the lab clearing its own logs. Another 20
OTRF recordings could not be read because antivirus blocked them.

**Converted queries**, from the collections as of 2026-12-25

| Source | Queries | About Windows PCs | Converted | Active |
|---|---|---|---|---|
| Splunk | 2,267 | 1,374 | 979 | 447 rules |
| Microsoft Sentinel | 5,368 | 1,149 | 346 | 10 rules |

926 converted Splunk queries come with a recording of their attack, and 902 (97%)
catch it. Most of what was refused counts events, combines several searches or
calculates values, which a rule about one event cannot do.

The silent clean logs did not show how loose some of these rules were: a big build of
this project set one off. Two reviewers then read all 473 active ones. We corrected 184
and moved 16 to trial, because they match ordinary work such as plugging in a USB drive.
Two more reviewers checked the corrections and a third tested their findings.

| Test of the active converted rules | Before | After |
|---|---|---|
| 1,853 made-up events of ordinary work (`tests/fixtures/ordinary-*.jsonl`) | 48 alerts | 7 alerts, all on commands worth a look |
| 6,611,239 records of clean logs | 0 alerts | 0 alerts |
| Splunk's 839 attack recordings, all rules together | 688 raise an alert | 680. The other 8 show only ordinary actions, such as opening Remote Desktop |

The other public rules have not had this review. On the same made-up events they raise
134 alerts, 17 of them high or critical. The converted rules in trial are uncorrected.

**False alarms** on Nextron's evtx-baseline v0.8.5 (clean machines)

| Logs | Records | Alerts | False incidents |
|---|---|---|---|
| Windows 10 | 784,156 | 9 | 1 |
| Windows 11 | 1,758,102 | 19 | 1 |
| Windows 11 (2023) | 1,794,003 | 77 | 1 |
| Windows 7, not used for tuning | 130,028 | 21 | 1 |
| Server 2022, not used for tuning | 242,133 | 13 | 0 |
| Server 2022 domain controller, not used for tuning | 451,934 | 65 | 0 |

The 2023 set gave 265 alerts before tuning. SigmaHQ tunes its rules against these
same logs, and nobody works on these machines, so expect more on a real PC. The
false incidents come from software installers.

**Live load** on a 16-core Windows 11 PC in ordinary use, two runs of 40 to 45 seconds:
1.1 to 1.4 million raw events, none missed, 3 to 7% of one core (under 0.5% of
the PC) and about 75 MB of memory. No false alarms in the second run; in the first,
one rule reported browsers that were being remote-controlled, which was true. Two
short runs say little about false alarms over weeks.

These runs came before live monitoring followed event logs. That part was measured
alone, without administrator rights: over 45 seconds it delivered all 49 records
Windows had written to the four busiest logs, and used too little processor time to
measure. `rulelab compare-logs` checks that live records convert exactly as saved
ones do: over 751 logs with 11,090 events, two rare fields differ.

**Speed on logs:** about 33,000 events a second with every active rule, including
reading the log. Matching runs on one core and log reading on four.

**Under full load** an earlier version lost events: about 170,000 of 1.6 million raw
events while a large program was built from scratch. The compiler had opened about
290,000 files through short names such as `PROGRA~1`, and the sensor asked Windows
for the long name each time. It now remembers the answers for two seconds. Replayed
offline with all rules, such a file open takes 4 microseconds instead of 1,600. With
this version installed, the same build was repeated once: none of about 2.1 million
raw events were missed, although the PC was more than 90% busy for most of the 74
seconds. The sensor used about 100 MB of memory. Several such builds at once have not
been tried. An ordinary build, and creating and deleting 47,000 files within 8
seconds, lost none even before.

## Known limits

- A program that floods the PC with events can still make the sensor fall behind.
  Nothing is lost at first, because Windows keeps up to 64 MB of events. Once
  Windows drops some, every program gets only a share for five seconds: 500 events a
  second, and file opens only within the first 100. Starts and ends of programs are
  never left out by the sensor. The portal shows how many events were missed.
- Details of a program, such as its original name, are missing if reading them takes
  more than a second. That can happen on network shares, and to files or folders
  that another program has locked. After five seconds of such waiting, or 20
  seconds of waiting of any kind, no more such details are read until the minute is
  over. The same goes for
  the long form of short names. The portal counts both as missed events.
- Short names in paths on network shares are not expanded, so rules can miss them.
- Nothing is blocked before it runs, and there is no protection against being stopped.
  An attacker with administrator rights can end the monitoring or undo an isolation.
- Whoever has the portal's password can stop programs and isolate machines.
- The service starts with Windows, but not first. What happens before it watches raises
  no alert. In a slow virtual machine that was the first minute after a restart.
- Isolation was tested on Windows 10 with one server address, not yet on machines that
  reach the server through Tailscale themselves.
- Live monitoring does not see loaded libraries or access to other programs'
  memory. `watch` says how many rules that leaves without data.
- Windows decides what its logs hold. By default PowerShell records only scripts it
  finds suspicious, and some logs are switched off. `watch` names both and changes
  neither.
- If the log service stops, `watch` says so and reconnects within about 30 seconds.
  Records written in that gap are missed.
- Only one live session runs at a time. Starting a second one ends the first.
- Name lookups are reported by the program making them, which can hide them.
  Everything else live comes from the Windows kernel.
- Ransomware that encrypts files without renaming them is not detected.
- Windows 11 reports only the first 1,024 characters of a command line, Windows 10
  only 512. The rest is read from the process itself, so it is missing for programs
  that end within about a second. Padding meant to exploit that raises an alert of its own.
- Process names and command lines can be faked. Rules that rely on them can be
  avoided by a careful attacker.
- Antivirus may quarantine saved alerts and test logs, because they quote attack
  commands. Do not turn antivirus off for this. A finished product should store
  alerts encoded. The rules themselves pass Microsoft Defender's scan.
- Whoever has the portal's password can switch rules off. The history shows every
  change, but there is one password and no separate roles.

## Licence

The code and `rules/core` are under the [Apache License 2.0](LICENSE). The public
rules keep their own authors and licences, listed in [rules/NOTICE.md](rules/NOTICE.md).
The `joesecurity` and `tsale` folders, in `rules/community` and `rules-trial/community`,
are under the GPL-3.0. They are separate files that the program only reads. Whoever
passes them on must follow the GPL-3.0 for them, or leave them out: everything else
works without them.

PIDboss is an independent project, not connected to SigmaHQ, Splunk, Microsoft or any
EDR vendor.
