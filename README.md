# PIDboss

**Watches every process on the floor and calls out the cheats.**

A small, self-hosted EDR (endpoint detection and response) for Windows, with
a small server and web portal for several machines.

> **Alpha.** An experiment, not a replacement for antivirus or a commercial EDR.
> It warns, and acts only when you click. Expect false alarms: most of the public rules have not
> been tuned for real PCs yet. Commands, files and settings may change. Try it on a
> machine you can afford to have trouble with, and read [Known limits](#known-limits).

It watches programs, network, files,
registry and Windows' event logs live, also which libraries programs load and what they do to
each other, or reads recorded events and saved logs. It rebuilds
the process tree, applies detection rules and prints alerts that explain
themselves. It needs no driver.

By itself it changes nothing on the machine. From an alert in the portal, you can stop
the program, quarantine its file or cut the machine off the network. See
[Investigate and respond](#investigate-and-respond).

## 4,845 detection rules from 8 sources

PIDboss stands on the work of people who share their detections. Every rule keeps its
author's name, and every alert shows it.

| Source | On by default | In trial | What it brings | Licence |
|---|---:|---:|---|---|
| **[SigmaHQ](https://github.com/SigmaHQ/sigma)** | 2,350 | 523 | The main community collection of Sigma rules | DRL 1.1 |
| **[Splunk Security Content](https://github.com/splunk/security_content)** | 468 | 517 | Splunk's searches, converted to Sigma by PIDboss | Apache-2.0 |
| **[Microsoft Sentinel](https://github.com/Azure/Azure-Sentinel)** | 10 | 359 | Microsoft's hunting and alert queries, converted to Sigma by PIDboss | MIT |
| **[mdecrevoisier](https://github.com/mdecrevoisier/SIGMA-detection-rules)** | 33 | 181 | Windows and Active Directory attacks | CC0 1.0 |
| **[Hayabusa](https://github.com/Yamato-Security/hayabusa-rules)** | 4 | 166 | Windows event logs, by Yamato Security | DRL 1.1 |
| **[Joe Security](https://github.com/joesecurity/sigma-rules)** | 8 | 103 | Malware behaviour, from the makers of Joe Sandbox | GPL-3.0 |
| **[tsale](https://github.com/tsale/Sigma_rules)** | 3 | 20 | Rules by Kostas, some with The DFIR Report | GPL-3.0 |
| **PIDboss's own** | 100 | – | Written for this project, each with its own tests | Apache-2.0 |
| **Total** | **2,976** | **1,869** | | |

Rules in trial are noisy, broad or unproven. They are off until you switch them on in
the portal. In 307 rules, 205 of them converted from Splunk and Microsoft, we corrected
patterns or levels that did not fit ordinary work, and each says what changed. [Credits and licences](rules/NOTICE.md) ·
[How rules are chosen](#rules) · [How well they do](#measured-results)

## Install

1. Download from the **[releases page](https://github.com/karuppan-sec/pidboss/releases)**: the server
   for Windows or Linux, and `PIDboss-Setup` for each Windows PC you want to watch.
2. Start the server, open its portal and choose **Machines**, then **Add a machine**.
3. Start `PIDboss-Setup` on the PC and paste the code.

**[The guide](INSTALL.md)** explains each step, why Windows warns about the files, and how to update and
remove PIDboss.

## Build it yourself

You need [Rust](https://rustup.rs). The program itself is still called `edr.exe`, its service
`EdrSensor` and the server `edr-server`. `python scripts/make-release.py 0.1.0-alpha.1 <folder>` makes
the files of a release.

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

The first time, it asks how deep PIDboss should sit in Windows:

| | User mode (choose this) | Kernel mode (just for fun) |
|---|---|---|
| Works on | Every PC | No ordinary PC: Windows refuses [our driver](#the-driver), because Microsoft has not signed it |
| Watch, alert, stop, freeze, quarantine, isolate, commands | Yes | Yes |
| Block a program before it starts | No | Yes |
| Keep others from ending the sensor | No, but [the guard](#the-guard) starts it again | Yes |

> [!WARNING]
> **Kernel mode is a toy.** We built it for fun, to see what a driver can do. It is not a
> feature to rely on.
>
> **Do not turn off Windows' driver signature checks to get it running**, neither with test
> mode nor with "Disable driver signature enforcement". Those checks keep malware out of
> the Windows kernel. Without them your PC is less safe than kernel mode could ever make
> it. Pick user mode: nothing there needs a driver.

If the driver does not start, you get user mode, and the installer says why. Scripts
answer the question with `--mode user` or `--mode kernel`. An update keeps the mode, and
`edr mode user` or `edr mode kernel` changes it later. The portal shows each machine's
mode.

`scripts/update-sensor.ps1` is the safer way to update: it installs the new version
only if its self-test passes, and brings the old one back if the new one does not
keep running. Only a few seconds go unwatched.

`edr uninstall` removes it. `Stop-Service EdrGuard, EdrSensor` pauses it, which `watch` and
`self-test` need, because only one can watch at a time. For all of these, and for updates,
first [allow stopping](#the-guard) in the portal. Its messages are in `service.log` and
`guard.log` in `C:\ProgramData\edr`, readable by administrators.

Once a machine has joined, its server decides which rules it runs, how loud they
are, and which matches are known to be harmless. The portal's Rules page changes
that, and machines follow within about 30 seconds. They keep a copy in
`C:\ProgramData\edr` for when the server is away. Until the first answer, and with
a server that was started without rules, the rules folder counts. `--rules <folder>`
always wins.

If the server cannot be reached, up to 10,000 alerts (at most 50 MB) wait in memory and are sent later.
They are lost if `watch` stops before then, and it says how many.

### The guard

`install` also sets up a guard. Three helpers keep each other running:

| Helper | Looks after |
|---|---|
| The sensor, a Windows service | The guard |
| The guard, a second and very small service | The sensor, both services' settings in Windows, and the check |
| The check, which Task Scheduler starts every minute and when something happens to a service | Both services, also if they are frozen |

Whatever was stopped, frozen, disabled, changed or deleted is put back, and the portal gets a high
alert that says what it was. Windows itself also restarts a service that ends. In our test, the guard
used no measurable processor time and 9 MB of memory, and the check 0.2 seconds a minute.

**Allow stopping.** Even an administrator cannot simply stop the services. To update, stop or uninstall
PIDboss, open Machines in the portal and choose **Allow stopping** for that PC. This lasts 15 minutes.
The PC asks the server, whose certificate it knows, so nobody on the PC can give that permission.
If the server is gone for good, start Windows in safe mode and run `edr uninstall` there. `edr install
--no-guard` leaves the guard out.

**Sysmon as the witness.** Sysmon is Microsoft's own recorder and a part of Windows 11, switched off at
first. It has what we cannot have: a driver signed by Microsoft, and a service that Windows protects
from other programs, like an antivirus. Next to PIDboss it does three things:

- It records who opens our services with the right to end, freeze or change them. The alert names that
  program.
- That record starts the check at once, rather than within a minute. If some program opens them all the
  time, the check stops listening for 10 minutes, so that it cannot slow down the PC.
- It feeds 73 rules that get no data otherwise: about named pipes, drivers, WMI, direct reading of the
  disk, and the trail of calls behind an access to another program.

```powershell
edr sysmon C:\sysmon-pidboss.xml
```

This writes settings for Sysmon that leave out what the sensor sees anyway, and says how to switch Sysmon
on. It does not do that by itself, because Sysmon adds a driver and has terms of its own.

**What this is not.** It is not a wall. Someone with administrator rights who knows PIDboss can still
switch it off, if they take every step in the right order and faster than we react. Only a driver signed by
Microsoft could change that. What the sensor sent before is safe on the server.

### Investigate and respond

Each alert has a page of its own in the portal. It shows the process tree with everything
that raised an alert, what each process did, a timeline, why the rule fired and what to
check next. **Normal Windows** shows beside it how Windows usually starts its own programs.

| Action | What happens | Undo |
|---|---|---|
| Stop | Ends the process, and what it started if you want. The sensor first checks that it is still the same process, and refuses programs Windows cannot run without | No |
| Freeze | The process, and what it started if you want, stops doing anything but stays in memory with all it knows | Let it go on, in the portal |
| Quarantine | Moves the file to `C:\ProgramData\edr\quarantine` in a scrambled form that cannot run. Refuses files that belong to Windows, and files over 1 GB | Put back, in the portal |
| Isolate | Blocks all network traffic except to the PIDboss server, also after a restart, and cuts open connections. Windows enforces it in its kernel. If someone removes it, the sensor puts it back within seconds and the portal says so | Reconnect, in the portal |
| Block | Keeps one exact program from starting, whatever its name. Only in [kernel mode](#the-driver). Refuses programs of Windows itself, and copies of them | Allow again, in the portal |
| Commands | Lists programs, files, connections, services, tasks, registry keys and names looked up, also while isolated | Nothing to undo |

Every action needs your confirmation, and the portal's Response page keeps a list. If an
isolated machine cannot reach the server within two minutes, it undoes the isolation by
itself. If the server is gone for good, run `edr release` on the machine as administrator.

All commands but one can only look. That one, `run`, runs any PowerShell with full rights,
for at most a minute. It stays off until the administrator of a machine types
`edr remote allow` there. The portal cannot switch it on.

The commands have a page that works like a terminal: arrow keys bring back earlier
ones, Tab completes them, `help` lists them, and `clear` empties the screen while the
record stays.

### The driver

**An experiment for fun. You do not need it, and should not weaken Windows for it.**

`driver/` is a small driver for the Windows kernel, written in Rust like the rest. It
does two things that no ordinary program can do: it keeps blocked programs from
starting, and keeps other programs from ending or changing the sensor. Everything else
works without it.

**It has run only in one virtual test machine with Windows 10**, for about half an hour. There it
passed Windows' own strict checks for drivers (Driver Verifier): 489 program starts with no
wrong decision, 15 times loading and unloading, and no memory left behind. Neither an
administrator nor the system account could end, pause or change the sensor. A mistake in a
driver stops the whole PC, so do not load it on a machine you need.

Windows only loads drivers that Microsoft has signed, and this one is not. So Windows
refuses it, and that is how it should stay on every PC that you use. **Leave driver
signature checks on.** We switched them off only inside a virtual machine that held
nothing, and threw that state away afterwards.

If you want to read, build or play with it, use such a virtual machine too. It needs 64-bit
Windows 10 version 2004 or later.

```powershell
scripts\build-driver.ps1
```

This writes `pidboss.sys`, without a signature. The installer offers kernel mode if that
file lies next to `edr.exe`.

If the PC goes down within two minutes after the driver was started, the sensor leaves
the driver off from then on, so that a bad one cannot stop the PC again and again.
`edr mode kernel` tries it again. Only our automatic tests have checked this so far, not
a real crash.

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
| `src/respond/` | Stops and freezes programs, quarantines files, isolates the machine, answers commands |
| `src/orders.rs` | What the portal may ask of a machine. Shared with the server |
| `driver/` | The driver for the Windows kernel. Just for fun, tried in one virtual machine |
| `src/service.rs` | Installs and runs the Windows services |
| `src/guard/` | Keeps the sensor running: the guard, the check, permission to stop, and Sysmon as witness |
| `sysmon/` | Settings for Sysmon next to PIDboss |
| `scripts/` | Updates an installed sensor, with a way back, and makes the files of a release |
| `setup/` | The installer: one file with the sensor and its rules |
| `src/report.rs` | Sends alerts to the server and fetches its decisions about rules |
| `src/policy.rs` | Those decisions: modes, levels and exceptions. Shared with the server |
| `server/` | The server and its web portal |
| `src/bin/rulelab/` | Imports public rules, converts Splunk and Microsoft queries, measures rule quality |

Live monitoring sees two things that Sysmon, the usual source for such rules, does
not: which program really started another when the parent is faked, and which
programs open files that hold passwords.

Three more kinds of events usually need Sysmon, and come here straight from Windows:

| Event | Where from (ETW) | What we add | What nobody tells us |
|---|---|---|---|
| A program loads a library | `Microsoft-Windows-Kernel-Process`, event 5 | Version details and who signed it, only when a rule asks | Hashes |
| A program opens another one | `Microsoft-Windows-Kernel-Audit-API-Calls`, event 5 | The rights that Windows gives for what was asked | Which code asked (`CallTrace`) |
| A program starts a thread in another one | Classic kernel thread events | The library the thread starts in, or that it starts in memory that belongs to no file | |

A rule that needs to know something nobody told us stays silent, rather than guessing. For 18
of the 2,976 rules that means always, unless Sysmon is installed. `edr check-rules` names them,
and the portal marks them. The same action by the same process on the same program is reported
once an hour, because some tools open every program every second.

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
- Its ATT&CK matrix shows for every technique how many rules are on and off, and
  lists them. See `server/README.md`.
- See `rules/NOTICE.md` for credits. Alerts must keep the rule author's name.

### Make your own rule

**Make a rule** in the portal leads through it in four steps, without knowing Sigma: what
to watch, when to fire and when not, how serious it is, and whether it works. You can begin
with an example or with a real alert. While you type, the server tries the rule:

- on your own examples, and shows which condition is in the way;
- on the examples of all other rules, to find harmless things that it would hit;
- on what your machines told so far. These are only the programs around earlier alerts,
  so silence there proves little.

A new rule starts as **watch only** unless you choose otherwise. The form writes ordinary
Sigma text, and you can go on in the text where the form is not enough. Rules from others
keep their author and licence when you change them in the form.

### Rules that count

One wrong password is nothing, and fifty of them are an attack. A rule can ask how many
events there are, in Sigma's older notation:

```yaml
detection:
  failed:
    EventID: 4625
  timeframe: 10m
  condition: failed | count(TargetUserName) by IpAddress >= 8
```

This alarms when one address tries at least 8 different accounts within 10 minutes. `count()`
counts every event, `by` takes several fields, and the time may be up to 24 hours. After an
alert, the rule stays silent about the same address for an hour. `by ProcessTree` is our own
addition and means everything that one program set off, however many shells are in between. Other
ways to calculate, such as sums, are refused. The form in the portal cannot write such rules,
but its text view can.

18 of PIDboss's own rules count: guessed passwords, searches for accounts and computers, many
accounts or services switched off, and many look-around commands in a row. 13 of them read
Windows' logs about sign-ins and accounts, and most of those only fire on a domain controller, which
needs the sensor there and Windows' auditing switched on. Each machine counts for itself, so an
attack that touches every machine only once stays unseen.

### Update the public rules

Clone SigmaHQ and import into a new folder:

```powershell
target\release\rulelab.exe import <sigma-repo> <new-folder> --demote rules\demoted.txt --keep rules
```

`rulelab adopt` does the same for any other Sigma collection, leaving out rules
that are already here.

`rulelab convert splunk <repo> <new-folder> --rules rules --rules rules-trial` turns
Splunk's published searches into Sigma rules, and `convert microsoft` does so for
Azure Sentinel's. A query whose meaning a rule about one event cannot keep, such as one that
counts events, is refused, and `report.tsv` in the new folder says why. `rulelab hits`
then shows which of the new rules fire on which logs, and `rulelab matches` which
rules fire on events you write yourself.

Many public rules expect an analyst to tune them, so we corrected loose ones. Such a
rule says why under `changed` and carries its own tests. `--keep` with the folder of the
present rules carries the corrections over to new copies, for `import`, `adopt` and
`convert`. The program names each corrected rule whose original is different by then.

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
| The same, with the converted rules | 680 of 839, 513 at high or critical | Flattering: the recordings were made to test those rules. It was 688 before we corrected the loose ones |
| The same, after closing gaps | 729 of 839, 541 at high or critical | More flattering still: these rules were made from the misses |
| The same, with rules that count | 741 of 839, 542 at high or critical | Flattering, too. In 2 of the 12 new ones, the rule only noticed strangers on the internet guessing the lab's passwords meanwhile |

OTRF counts leave out alerts caused by the lab clearing its own logs. Another 20
OTRF recordings could not be read because antivirus blocked them.

**Converted queries**, from the collections as of 2026-12-25

| Source | Queries | About Windows PCs | Converted | Active |
|---|---|---|---|---|
| Splunk | 2,267 | 1,374 | 979 | 468 rules |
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

The converted rules in trial are uncorrected.

**The other public rules** went through a different check on 2026-12-26: every alert of a
test installation on a developer's PC, the same made-up events and the recorded attacks. We corrected
68 of them. Only rules that fired, or that look at nothing but short words, were read one
by one.

| Test of all active rules | Before | After |
|---|---|---|
| 1,853 made-up events of ordinary work | 142 matches, 19 high or critical | 119, 6 high, 51 only low |
| 1,125 process starts that had raised an alert on a developer's PC | 938 matches, 485 high or critical | 408, 148 high or critical |
| 6,611,239 records of clean logs | 421 alerts | 420 alerts |
| 922 recorded attacks from Splunk and EVTX-ATTACK-SAMPLES that raise an alert | 922, 709 at high or critical | 922, 708 at high or critical. 6 raise only a low one |

Much of what is left on the developer's PC are long shell commands that merely mention the
name of an attack tool.

**Missed attacks.** We read all 159 of Splunk's recordings that raised no alert. For 49 of them
one event was enough to tell, so we corrected and switched on 25 public rules and wrote 24. They
raise no alert on the clean logs and on the made-up events of ordinary work. That proves less
than it seems: for about half of them, nothing similar happens in those logs. One of the 49 needs data
that the sensor does not collect, and some others need Windows auditing. The remaining 110
recordings mostly show ordinary actions or needed events to be counted, which ten of them now get.

**False alarms** on Nextron's evtx-baseline v0.8.5 (clean machines)

| Logs | Records | Alerts | False incidents |
|---|---|---|---|
| Windows 10 | 784,156 | 8 | 1 |
| Windows 11 | 1,758,102 | 12 | 1 |
| Windows 11 (2023) | 1,794,003 | 45 | 1 |
| Windows 7 | 130,028 | 18 | 0 |
| Server 2022 | 242,133 | 4 | 0 |
| Server 2022 domain controller | 451,934 | 21 | 0 |
| Server 2022 in Azure | 1,450,883 | 38 | 1 |

The 2023 set gave 265 alerts before tuning. The seven sets together gave 420 until programs that
keep opening LSASS were reported once an hour instead of once a minute, and 229 after that. On
2026-12-27 we read the events behind all of these and corrected the rules, which left 146, 58 of
them high or critical. 31 come from Windows setting up its own logging at the first start, before
a sensor could be there. None of our rules that count fired.

So these logs are no longer a test: we and SigmaHQ have both tuned rules against them, and nobody
works on these machines. Expect more on a real PC. The false incidents come from software
installers.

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

**Libraries, access and threads** were tried in a virtual machine with Windows 10 and one
processor. A test program opened other programs 395 times, loaded 80 libraries and started 7
threads in another program: every one was seen. We imitated ten attacks, such as opening LSASS,
starting code in it, and loading a planted library. Nine raised an alert, and the last counted
as a repeat, because the same program had started code elsewhere within the same minute. A minute
of ordinary use (Edge, Settings, Task Manager, 60 command prompts and more) first raised
alerts on Task Manager, Resource Monitor and `tasklist`. The rule now knows these three, and
stayed silent from then on. The sensor used 0.1 to 0.5% of the processor and missed nothing.
That is one machine and a few minutes: expect more false alarms on a real PC, above all from
installers and system tools.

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
- Code can get into another program without starting a thread there, for example by hijacking
  one that already runs. Then we only see that the program was opened, with which rights.
- The library a thread starts in is looked up about a second later. If its program has ended by
  then, or Windows protects it, rules about that stay silent.
- Signatures are checked without asking the internet, so a withdrawn certificate still counts.
- In user mode, nothing is blocked before it runs.
- [The guard](#the-guard) makes it hard to switch PIDboss off, not impossible. We tested it by unit tests
  and by ordinary use in one virtual machine with Windows 10: installing, updating, refusing to stop,
  stopping with permission, coming back, restarting Windows and uninstalling. We did not try it against
  someone who attacks it.
- The setup of version 0.1.0-alpha.1 was tried in one virtual machine with Windows 10 22H2 and one with
  Windows 11 26H2, with Defender on: installing, updating and removing. After removing, only the data
  folder was left.
- We tried Sysmon next to PIDboss for one evening, in one virtual machine with Windows 11 26H2 and in
  ordinary use: installing, updating, restarting Windows, opening programs. While 17 programs were opened
  in a row, the sensor took 2.8% of one processor core and Sysmon 1.5%. That Sysmon names an attacker is
  tested only with made-up records.
- Every new Windows can change what it reports. On Windows 11 26H2, its usual source for network connections
  said nothing at all, so an earlier version of the sensor saw none there. Now they come from another
  source. `self-test` passes all its 18 checks on Windows 10 22H2 and Windows 11 26H2, each in one virtual
  machine. On 25H2 this version has not run live yet. Run `self-test` after each big update of Windows:
  `watch` does not notice by itself when a source falls silent.
- Whoever ends the monitoring also ends the watch over an isolation. In our test, deleting the filters
  opened the network for about two seconds each time, until the sensor put them back.
- The driver knows a blocked program by its content. Changing one byte makes it another
  program. Administrators can still stop the sensor's service the proper way, and the
  driver obeys whoever runs as the system while the sensor is stopped.
- Whoever has the portal's password can stop programs, isolate machines and look around
  on them, and can run anything where `edr remote allow` was typed.
- The service starts with Windows, but not first. What happens before it watches raises
  no alert. In a slow virtual machine that was the first minute after a restart.
- Isolation was tested on Windows 10 with one server address, not yet on machines that
  reach the server through Tailscale themselves.
- Some kinds of events need Sysmon, such as named pipes and loaded drivers. `watch` says how many
  rules get no data.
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

## Who made this

[karuppan-sec](https://github.com/karuppan-sec), together with [Claude](https://claude.com), an AI by
Anthropic. Most detection rules come from the people named in [rules/NOTICE.md](rules/NOTICE.md).

## Licence

The code and `rules/core` are under the [Apache License 2.0](LICENSE). The public
rules keep their own authors and licences, listed in [rules/NOTICE.md](rules/NOTICE.md).
The `joesecurity` and `tsale` folders, in `rules/community` and `rules-trial/community`,
are under the GPL-3.0. They are separate files that the program only reads. Whoever
passes them on must follow the GPL-3.0 for them, or leave them out: everything else
works without them.

PIDboss is an independent project, not connected to SigmaHQ, Splunk, Microsoft or any
EDR vendor.
