use anyhow::{bail, Context, Result};
use edr::engine::{Alert, Engine, Kind};
use edr::event::Event;
use edr::guard;
use edr::live::{self, selftest, Live, Summary};
use edr::report::{Membership, Reporter};
use edr::respond;
use edr::service::{self, Mode, Part};
use edr::sigma::{self, Rule, RuleSet};
use edr::winlog;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

const USAGE: &str = "\
PIDboss (alpha): watches this PC and warns. It acts only on orders
from the portal.

Usage:
  edr watch [--for <seconds>] [--record <file>] [--offline] [--rules <dir>] [--json]
  edr self-test
  edr sysmon <file>
  edr enroll <code>
  edr install [--mode <user | kernel>] [--driver <pidboss.sys>] [--rules <dir>] [--no-guard]
  edr mode <user | kernel> [--driver <pidboss.sys>]
  edr uninstall
  edr release
  edr remote <allow | forbid>
  edr replay <events.jsonl | -> [--rules <dir>] [--json]
  edr scan-log <file.evtx> [--rules <dir>] [--json]
  edr check-rules [--rules <dir>]

watch and self-test need a terminal that runs as administrator. watch runs
until Ctrl+C. By itself it only reports. On an enrolled PC it also carries out
what someone orders in the portal: stopping or freezing a program, quarantining
a file, blocking a program, isolating the PC from the network, looking around
with commands. --record keeps every
event it judged, for a later replay. Those files hold private details such as
file names and command lines.

enroll joins the central server, with a code from its portal. From then on, watch
also reports there. --offline keeps a run to this screen. --report <file> uses
another membership file, also for replay.

install makes watching a Windows service that starts with the PC and restarts
itself. It needs an enrolled PC, and an administrator. Run it again to update.
The first time, it asks how deep PIDboss should sit in Windows:
  user mode    works on every PC
  kernel mode  just for fun: an experiment that also blocks programs, and keeps
               others from ending the sensor. It needs the driver pidboss.sys,
               next to edr.exe or named with --driver. Microsoft has not signed
               it, so Windows refuses it and you get user mode. Do not turn off
               Windows' driver signature checks for it.
mode changes that later. An update keeps it.

install also sets up a guard, a second small service, and a check that Windows
makes every minute. They keep the sensor running, even against someone with
administrator rights. Before you update, stop or uninstall it, open Machines in
the portal and choose \"Allow stopping\" for this PC. If the server is gone for
good, start Windows in safe mode and uninstall there. --no-guard leaves all that
out, so that anyone with administrator rights can stop the sensor.

uninstall removes the services and ends an isolation. release only ends the
isolation, for when the server cannot be reached.

sysmon writes settings for Sysmon, Microsoft's own recorder, into a file. With
Sysmon next to it, PIDboss can say who tried to switch it off, and more rules
get data. The command also says how to switch Sysmon on; it does not do that.

remote allow lets the portal run any PowerShell command here, with full rights.
Without it, the portal's commands can only look.

The rules folder defaults to ./rules.";

/// Whether this is the service of a PC with a guard. Then each looks after the
/// other.
static GUARDED: AtomicBool = AtomicBool::new(false);

fn main() -> Result<()> {
    let mut chosen_rules: Option<PathBuf> = None;
    let mut json = false;
    let mut limit = None;
    let mut record = None;
    let mut offline = false;
    let mut report: Option<PathBuf> = None;
    let mut mode: Option<String> = None;
    let mut driver: Option<PathBuf> = None;
    let mut guarded = true;
    let mut words = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rules" => chosen_rules = Some(args.next().context("--rules needs a folder")?.into()),
            "--json" => json = true,
            "--offline" => offline = true,
            "--no-guard" => guarded = false,
            "--report" => report = Some(args.next().context("--report needs a file")?.into()),
            "--mode" => mode = Some(args.next().context("--mode needs user or kernel")?),
            "--driver" => driver = Some(args.next().context("--driver needs a file")?.into()),
            "--for" => {
                let seconds = args.next().context("--for needs a number of seconds")?;
                limit = Some(Duration::from_secs(seconds.parse().context("--for needs a number")?));
            }
            "--record" => record = Some(PathBuf::from(args.next().context("--record needs a file")?)),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            other if other.starts_with("--") => bail!("unknown option {other}\n\n{USAGE}"),
            _ => words.push(arg),
        }
    }
    if words.first().is_some_and(|w| w == "watch") && report.is_none() {
        report = Some(Membership::default_path()).filter(|p| p.exists());
    }
    let report = report.filter(|_| !offline);
    // Whoever names a folder wants those rules, whatever the server says.
    let follow = chosen_rules.is_none();
    let rules_dir = chosen_rules.unwrap_or_else(|| "rules".into());
    match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["watch" | "self-test"] if service::running() => bail!(
            "the PIDboss service is already watching this PC, and only one can. \
             To use this command, choose \"Allow stopping\" for this PC in the portal, then run: \
             Stop-Service EdrGuard, EdrSensor"
        ),
        ["watch"] => watch(&rules_dir, follow, json, limit, record.as_deref(), report.as_deref()),
        ["self-test"] => self_test(),
        ["sysmon", file] => sysmon(Path::new(file)),
        [selftest::HELPER, _] => selftest::helper(),
        ["replay", source] => replay(source, &rules_dir, follow, json, report.as_deref()),
        ["scan-log", file] => scan_log(Path::new(file), &rules_dir, json),
        ["enroll", code] => enroll(code, report.as_deref()),
        ["install"] => install(&rules_dir, mode.as_deref(), driver, guarded),
        ["mode", choice] => change_mode(choice, driver),
        ["uninstall"] => {
            service::uninstall()?;
            // Nobody could end the isolation from the portal any more.
            respond::isolate::release().context("putting this PC back on the network")?;
            respond::remote::allow_run(false)?;
            println!("The service is removed. This PC is no longer watched.");
            Ok(())
        }
        ["release"] => {
            respond::isolate::release().context("this needs a terminal that runs as administrator")?;
            println!("This PC is not isolated any more.");
            Ok(())
        }
        ["remote", choice @ ("allow" | "forbid")] => {
            respond::remote::allow_run(choice == "allow")?;
            println!(
                "The portal {} run any PowerShell command here, with full rights.",
                if choice == "allow" { "can now" } else { "can no longer" }
            );
            Ok(())
        }
        [command, ref how @ ..] if command == Part::Sensor.command() => {
            if how.contains(&service::ALONE) {
                guard::permit::set(guard::permit::Permit::Always);
            } else {
                GUARDED.store(true, Relaxed);
            }
            let watch = |rules: &Path| watch(rules, true, false, None, None, Some(&Membership::default_path()));
            service::run(Part::Sensor, how.contains(&service::BARE), watch)
        }
        [command, ref how @ ..] if command == Part::Guard.command() => {
            let guard = |_: &Path| guard::run(Membership::load(&Membership::default_path())?);
            service::run(Part::Guard, how.contains(&service::BARE), guard)
        }
        [guard::task::COMMAND] => {
            for tale in guard::check(Membership::load(&Membership::default_path()).ok())? {
                println!("{}", tale.line());
            }
            Ok(())
        }
        ["check-rules"] => {
            let (rules, bad) = load(&rules_dir)?;
            for r in rules.iter().filter(|r| !r.tested) {
                eprintln!("warning: {} has no match and ignore tests", r.id);
            }
            println!("{} rules loaded, {bad} rejected", rules.len());
            let hungry = |r: &&Rule| {
                let kinds = r.categories();
                kinds.iter().all(|kind| live::gaps(kind).is_some_and(|gaps| !r.can_fire(gaps)))
            };
            let hungry: Vec<&Rule> = rules.iter().filter(hungry).collect();
            if !hungry.is_empty() {
                println!("{} can only match events from Sysmon's log or a file, because Windows does not tell what they ask for:", hungry.len());
                hungry.iter().for_each(|r| println!("  {}", r.title));
            }
            if bad > 0 {
                std::process::exit(1);
            }
            Ok(())
        }
        _ => bail!("{USAGE}"),
    }
}

const CHOICE: &str = "\
How deep should PIDboss sit in Windows?

  1  User mode (recommended)
     Works on every PC. Watches, alerts, and can stop, freeze, quarantine and
     isolate.

  2  Kernel mode (just for fun)
     An experiment that also blocks programs before they start, and keeps
     others from ending the sensor. A mistake in the driver can stop the whole
     PC. Microsoft has not signed it, so Windows refuses it and you get user
     mode.
     Do NOT turn off Windows' driver signature checks for this. They keep
     malware out of the kernel, and that is worth far more than this mode.
";

/// Asks until there is a usable answer. Nothing typed means user mode.
fn ask_mode(input: &mut dyn BufRead, driver: Option<PathBuf>) -> Result<Mode> {
    println!("{CHOICE}");
    loop {
        print!("Type 1 or 2 [1]: ");
        io::stdout().flush()?;
        let mut line = String::new();
        input.read_line(&mut line)?;
        match line.trim() {
            "" | "1" => return Ok(Mode::User),
            "2" if driver.is_some() => return Ok(Mode::Kernel(driver)),
            "2" => println!("Kernel mode needs the driver, a file pidboss.sys next to edr.exe. It is not there."),
            _ => {}
        }
    }
}

/// What was typed as a mode. `installed` is whether this PC has the driver.
fn named_mode(name: &str, driver: Option<PathBuf>, installed: bool) -> Result<Mode> {
    match name {
        "user" => Ok(Mode::User),
        "kernel" if driver.is_some() || installed => Ok(Mode::Kernel(driver)),
        "kernel" => bail!(
            "kernel mode needs the driver, a file pidboss.sys next to edr.exe or named with --driver; nothing was changed"
        ),
        other => bail!("there is no mode {other}, only user and kernel"),
    }
}

/// The driver that someone named, or the one that came with this program.
fn find_driver(named: Option<PathBuf>) -> Result<Option<PathBuf>> {
    if let Some(file) = named {
        if !file.is_file() {
            bail!("there is no file {}; nothing was changed", file.display());
        }
        return Ok(Some(file));
    }
    let beside = std::env::current_exe()?.with_file_name("pidboss.sys");
    // The installed program lies next to the driver in use.
    Ok(Some(beside).filter(|f| f.is_file() && f.parent() != Some(&service::folder())))
}

fn change_mode(name: &str, driver: Option<PathBuf>) -> Result<()> {
    let mode = named_mode(name, find_driver(driver)?, service::has_driver())?;
    let changed = service::change_mode(&mode);
    if service::installed() {
        tell_mode();
    }
    changed
}

fn tell_mode() {
    println!(
        "This PC is in {}",
        if service::has_driver() {
            "kernel mode: programs can be blocked, and others cannot end the sensor."
        } else {
            "user mode. Programs cannot be blocked before they start."
        }
    );
}

fn install(rules_dir: &Path, mode: Option<&str>, driver: Option<PathBuf>, guarded: bool) -> Result<()> {
    // Better to find out now than from a service that keeps failing.
    let (rules, bad) = load(rules_dir)?;
    if rules.is_empty() || bad > 0 {
        bail!("{} rules are usable and {bad} are not; nothing was installed", rules.len());
    }
    Membership::load(&Membership::default_path())
        .context("this PC must join the server first, with \"edr enroll\", and this needs an administrator")?;
    let (driver, kernel) = (find_driver(driver)?, service::has_driver());
    let mode = match mode {
        Some(name) => named_mode(name, driver, kernel)?,
        // An update keeps what was chosen.
        None if kernel => Mode::Kernel(driver),
        None if !service::installed() && io::stdin().is_terminal() => ask_mode(&mut io::stdin().lock(), driver)?,
        None => Mode::User,
    };
    let mode = service::install(rules_dir, &mode, guarded)?;
    println!("The service runs from {} and starts with Windows.", service::folder().display());
    if guarded {
        println!(
            "A guard keeps it running. To update, stop or uninstall it later, first choose \"Allow stopping\" for this PC \
             in the portal, under Machines."
        );
    }
    tell_mode();
    mode.context("the sensor runs, but the wanted mode did not work")
}

fn load(dir: &Path) -> Result<(Vec<Rule>, usize)> {
    let (rules, errors) = sigma::load_dir(dir)?;
    for (path, error) in &errors {
        eprintln!("rejected {}: {error:#}", path.display());
    }
    Ok((rules, errors.len()))
}

fn watch(
    rules_dir: &Path,
    follow: bool,
    json: bool,
    limit: Option<Duration>,
    record: Option<&Path>,
    report: Option<&Path>,
) -> Result<()> {
    // Before the rules, which take a while to load: an isolation must hold, and
    // someone may want to help, from the first moment.
    if let Some(file) = report {
        respond::start(Membership::load(file)?);
    }
    let guard = match report {
        Some(file) if GUARDED.load(Relaxed) => Some(guard::begin(Membership::load(file)?)),
        _ => None,
    };
    let mut session = Session::start(rules_dir, follow, json, report)?;
    let mut record = match record {
        Some(path) => Some(BufWriter::new(
            File::create(path).with_context(|| format!("creating {}", path.display()))?,
        )),
        None => None,
    };
    let mut watched = session.wanted();
    let mut live = Live::start(&watched)?;
    let mut logs = live.log_changes();
    let (all, mut fed) = session.coverage(|rule| live.feeds(rule));
    eprintln!("Watching this PC with {fed} of {all} rules. Press Ctrl+C to stop.");
    explain_gaps(&session, &live, all - fed);

    let start = Instant::now();
    let started = SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as u64);
    // Counted by earlier sessions, if new rules needed another one.
    let mut before = Summary::default();
    let cpu_before = live::cpu_time();
    let load = |start: Instant| {
        (live::cpu_time() - cpu_before).as_secs_f64() / start.elapsed().as_secs_f64() * 100.0
    };
    let mut lost = 0;
    let mut checked: Option<Instant> = None;
    while !live.stopping() && limit.is_none_or(|l| start.elapsed() < l) {
        guard::went_round();
        for alert in guard.iter().flat_map(|alerts| alerts.try_iter()) {
            session.pass_on(alert);
        }
        if let Some(event) = live.wait() {
            if event.category == "process_creation" {
                guard::saw_a_start();
            }
            if let Some(file) = &mut record {
                serde_json::to_writer(&mut *file, &event)?;
                file.write_all(b"\n")?;
            }
            session.handle_with(event, |event| live.look_closer(event));
        }
        session.tell(SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as u64));
        if session.follow() {
            let wanted = session.wanted();
            // Starting anew misses events for a moment, so only if it helps.
            if live.lacks(&wanted) {
                let s = live.stop()?;
                before = before + s;
                watched.extend(wanted.iter().cloned());
                live = Live::start(&watched)?;
            }
            live.want(&wanted);
            // Before looking at the rules, so that a change meanwhile counts.
            logs = live.log_changes();
            let all;
            (all, fed) = session.coverage(|rule| live.feeds(rule));
            eprintln!("The server changed the rules: now {fed} of {all}.");
            checked = None;
        }
        if live.log_changes() != logs {
            logs = live.log_changes();
            let all;
            (all, fed) = session.coverage(|rule| live.feeds(rule));
            eprintln!("Other event logs than before can be read: now {fed} of {all} rules get data.");
            checked = None;
        }
        if respond::isolate::changed() || checked.is_none_or(|c| c.elapsed() > Duration::from_secs(30)) {
            checked = Some(Instant::now());
            if let Err(e) = live.insist() {
                eprintln!("warning: a source of events could not be switched on again: {e}");
            }
            let summary = before + live.summary();
            let blind: Vec<_> = session.wanted().into_iter().filter(|c| !live.supplies(c)).collect();
            session.status(serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "started": started,
                "rules": fed,
                "policy": session.policy,
                "rejected": session.rejected,
                "blind": blind,
                "starved": session.starved(&live),
                "excepted": session.engine.excepted,
                "seen": summary.seen,
                "missed": summary.lost,
                "cpu_percent": load(start),
                "responds": report.is_some(),
                "isolated": respond::isolate::is_isolated(),
                "isolation_restored": respond::isolate::times_restored(),
                "kernel": respond::kernel::status(),
                "kernel_trouble": respond::kernel::trouble(),
                "remote_run": respond::remote::run_allowed(),
                "guard": guard::status(),
            }));
            let now = summary.lost;
            if now > lost {
                eprintln!("warning: {} events were missed because this PC was too busy", now - lost);
                lost = now;
            }
        }
    }
    if let Some(mut file) = record {
        file.flush()?;
    }
    let (time, cpu) = (start.elapsed().as_secs(), load(start));
    let s = before + live.stop()?;
    session.finish(&format!("{} missed", s.lost));
    if s.lost > 0 {
        let [windows, share] = s.dropped;
        let details = s.lost - windows - share;
        eprintln!("missed: {windows} dropped by Windows, {share} of programs that did too much, {details} lack a detail");
    }
    eprintln!(
        "{time} s, {} raw events, {cpu:.1}% of one processor core, {} registry changes without a name",
        s.seen,
        s.unnamed
    );
    Ok(())
}

/// Writes down what Sysmon should record. Switching it on is for the person at
/// the PC: it adds a driver to Windows and has terms of its own to accept.
fn sysmon(file: &Path) -> Result<()> {
    std::fs::write(file, guard::witness::SETTINGS).with_context(|| format!("writing {}", file.display()))?;
    let path = std::path::absolute(file)?;
    println!("Settings written to {}.", path.display());
    if guard::witness::here() {
        println!("Sysmon runs here already. To have it use them instead of its present settings, as administrator:");
        println!("  sysmon -c \"{}\"", path.display());
    } else {
        println!("Sysmon does not run here. On Windows 11, in a PowerShell window as administrator:");
        println!("  Enable-WindowsOptionalFeature -Online -FeatureName Sysmon -All");
        println!("  sysmon -i \"{}\"", path.display());
        println!("The second command shows Microsoft's terms first. PIDboss notices Sysmon within a minute or two.");
    }
    Ok(())
}

/// Says which rules wait for data this PC does not record, and why.
fn explain_gaps(session: &Session, live: &Live, idle: usize) {
    let (_, scripts) = session.coverage(|r| r.category == "ps_script");
    if scripts > 0 && !live.logs.all_scripts {
        eprintln!("PowerShell records only scripts it finds suspicious; {scripts} rules see just those.");
    }
    if idle == 0 {
        return;
    }
    eprintln!("{idle} rules get no data here. Most need Sysmon or a driver.");
    for (channel, service) in &live.logs.switched_off {
        let (_, n) = session.coverage(|r| r.category.strip_prefix("service:") == Some(service));
        if n > 0 && !live.supplies(&format!("service:{service}")) {
            eprintln!("  {n} wait for a log that is switched off: {channel}");
        }
    }
}

/// Joins the central server and keeps the membership where only
/// administrators can read it.
fn enroll(code: &str, file: Option<&Path>) -> Result<()> {
    let default = Membership::default_path();
    let path = file.unwrap_or(&default);
    let folder = path.parent().context("the file needs a folder")?;
    // Before using up the code, make sure the result can be saved.
    std::fs::create_dir_all(folder)
        .and_then(|()| File::create(path.with_extension("new")).map(|_| ()))
        .with_context(|| format!("cannot write to {}; run this as administrator", folder.display()))?;
    if file.is_none() {
        live::restrict_to_administrators(folder)?;
    }
    let name = std::env::var("COMPUTERNAME").unwrap_or_default();
    let fresh = path.with_extension("new");
    let member = Membership::enroll(code, &name).inspect_err(|_| {
        std::fs::remove_file(&fresh).ok();
    })?;
    std::fs::write(&fresh, serde_json::to_vec_pretty(&member)?)?;
    std::fs::rename(&fresh, path)?;
    println!("This PC now belongs to {}. \"edr watch\" reports there.", member.address);
    Ok(())
}

fn self_test() -> Result<()> {
    let results = selftest::run()?;
    for (what, seen) in &results {
        println!("{}  {what}", if *seen { "ok    " } else { "FAILED" });
    }
    if results.iter().any(|(_, seen)| !seen) {
        bail!("live monitoring does not see everything on this PC");
    }
    println!("Live monitoring works on this PC.");
    Ok(())
}

fn replay(source: &str, rules_dir: &Path, follow: bool, json: bool, report: Option<&Path>) -> Result<()> {
    let mut session = Session::start(rules_dir, follow, json, report)?;
    let input: Box<dyn BufRead> = if source == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(BufReader::new(File::open(source).with_context(|| format!("opening {source}"))?))
    };

    let mut skipped = 0;
    for (i, line) in input.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        session.follow();
        match serde_json::from_str(&line) {
            Ok(event) => session.handle(event),
            Err(e) => {
                eprintln!("line {}: skipped, {e}", i + 1);
                skipped += 1;
            }
        }
    }
    session.finish(&format!("{skipped} bad lines"));
    Ok(())
}

fn scan_log(file: &Path, rules_dir: &Path, json: bool) -> Result<()> {
    let mut session = Session::start(rules_dir, false, json, None)?;
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get() / 2).max(1);
    let (records, damaged) = winlog::read(file, threads, |event| session.handle(event))?;
    session.finish(&format!("{records} log records, {damaged} damaged"));
    Ok(())
}

struct Session {
    engine: Engine,
    reporter: Option<Reporter>,
    json: bool,
    alerts: u64,
    incidents: u64,
    /// The server's decision about rules that is in force, if any.
    policy: String,
    /// How many of the server's rules were unusable here.
    rejected: usize,
}

impl Session {
    /// With `follow`, the server's rules replace those in the folder.
    fn start(rules_dir: &Path, follow: bool, json: bool, report: Option<&Path>) -> Result<Session> {
        let own = load(rules_dir).map(|(rules, _)| rules);
        let reporter = match report {
            Some(file) => {
                let member = Membership::load(file)?;
                eprintln!("Reporting to {}", member.address);
                let folder = file.parent().filter(|_| follow).map(Path::to_path_buf);
                Some(Reporter::start(member, folder)?)
            }
            None => None,
        };
        let engine = Engine::default();
        let policy = String::new();
        let mut session = Session { engine, reporter, json, alerts: 0, incidents: 0, policy, rejected: 0 };
        // The server's rules from last time serve even if the folder is gone.
        session.follow();
        if session.engine.rules().is_empty() {
            session.engine.set_rules(Arc::new(RuleSet::new(own?)));
        }
        if session.engine.rules().is_empty() {
            bail!("no usable rules in {}", rules_dir.display());
        }
        Ok(session)
    }

    /// Puts the server's newest decision about rules in force, if there is one.
    fn follow(&mut self) -> bool {
        let Some(update) = self.reporter.as_ref().and_then(Reporter::update) else { return false };
        if let Some((rules, rejected)) = update.rules {
            for reason in &rejected {
                eprintln!("rejected {}", short(reason));
            }
            self.rejected = rejected.len();
            self.engine.set_rules(Arc::new(rules));
        }
        self.engine.set_tuning(update.policy.tuning);
        self.policy = update.policy.version;
        true
    }

    /// Every kind of event that some rule looks at.
    fn wanted(&self) -> HashSet<String> {
        self.engine.rules().iter().flat_map(|r| r.categories()).map(String::from).collect()
    }

    /// How many rules there are, and how many a source can feed.
    fn coverage(&self, feeds: impl Fn(&Rule) -> bool) -> (usize, usize) {
        let rules = self.engine.rules();
        (rules.len(), rules.iter().filter(|r| feeds(r)).count())
    }

    /// Rules that see the right kind of event, but never what they need of it.
    fn starved(&self, live: &Live) -> Vec<&str> {
        let kind = |r: &Rule| r.categories().into_iter().any(|category| live.supplies(category));
        self.engine.rules().iter().filter(|r| kind(r) && !live.feeds(r)).map(|r| r.id.as_str()).collect()
    }

    fn handle(&mut self, event: Event) {
        self.handle_with(event, |_| false);
    }

    fn handle_with(&mut self, event: Event, look_closer: impl FnMut(&mut Event) -> bool) {
        for alert in self.engine.process_with(event, look_closer) {
            self.pass_on(alert);
        }
    }

    fn pass_on(&mut self, alert: Alert) {
        match alert.kind {
            _ if alert.quiet => {}
            Kind::Incident => self.incidents += 1,
            _ => self.alerts += 1,
        }
        if let Some(reporter) = &self.reporter {
            reporter.alert(&alert);
        }
        if self.json {
            println!("{}", serde_json::to_string(&alert).expect("alerts are plain data"));
        } else if !alert.quiet {
            print(&alert);
        }
    }

    /// Reports the process trees behind recent alerts.
    fn tell(&mut self, now: u64) {
        let Some(reporter) = &self.reporter else { return };
        for story in self.engine.stories(now) {
            reporter.story(story);
        }
    }

    fn status(&self, status: serde_json::Value) {
        if let Some(reporter) = &self.reporter {
            reporter.status(status);
        }
    }

    fn finish(mut self, note: &str) {
        self.tell(u64::MAX);
        eprintln!(
            "{} events, {} alerts, {} incidents, {} repeats suppressed, {note}",
            self.engine.events, self.alerts, self.incidents, self.engine.suppressed
        );
        let unsent = self.reporter.map_or(0, Reporter::finish);
        if unsent > 0 {
            eprintln!("warning: {unsent} alerts did not reach the server");
        }
    }
}

/// Long text is cut on screen. `--json` always has all of it.
fn short(text: &str) -> String {
    const MAX: usize = 300;
    match text.char_indices().nth(MAX) {
        Some((end, _)) => format!("{}... ({} characters)", &text[..end], text.chars().count()),
        None => text.to_string(),
    }
}

fn print(a: &Alert) {
    let level = format!("{:?}", a.level).to_uppercase();
    let label = if a.kind == Kind::Incident { "INCIDENT" } else { level.as_str() };
    println!("[{label}] {} ({})", a.title, a.rule_id);
    if let Some(author) = &a.author {
        println!("    author:  {author}");
    }
    let names: Vec<&str> =
        a.lineage.iter().map(|p| p.rsplit('\\').next().unwrap_or(p)).collect();
    if !names.is_empty() {
        println!("    tree:    {}", names.join(" > "));
    }
    if !a.command_line.is_empty() {
        println!("    command: {}", short(&a.command_line));
    }
    for (i, line) in a.why.iter().enumerate() {
        println!("    {:<8} {}", if i == 0 { "why:" } else { "" }, short(line));
    }
    for (i, line) in a.record.iter().take(8).enumerate() {
        println!("    {:<8} {}", if i == 0 { "record:" } else { "" }, short(line));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_installation_asks_for_the_mode() {
        let ask = |typed: &str, driver: Option<&str>| {
            ask_mode(&mut typed.as_bytes(), driver.map(PathBuf::from)).unwrap()
        };
        let kernel = Mode::Kernel(Some("pidboss.sys".into()));
        assert_eq!(ask("2\r\n", Some("pidboss.sys")), kernel);
        assert_eq!(ask("yes\n3\n 2 \n", Some("pidboss.sys")), kernel, "asks again");
        assert_eq!(ask("1\n", Some("pidboss.sys")), Mode::User);
        assert_eq!(ask("\n", Some("pidboss.sys")), Mode::User, "nothing typed");
        assert_eq!(ask("", Some("pidboss.sys")), Mode::User, "nobody there");
        assert_eq!(ask("2\n1\n", None), Mode::User, "no driver to use");
    }

    #[test]
    fn a_mode_can_be_named() {
        let file = || Some(PathBuf::from("a.sys"));
        assert_eq!(named_mode("user", file(), true).unwrap(), Mode::User);
        assert_eq!(named_mode("kernel", file(), false).unwrap(), Mode::Kernel(file()));
        assert_eq!(named_mode("kernel", None, true).unwrap(), Mode::Kernel(None), "keeps the driver");
        assert!(named_mode("kernel", None, false).unwrap_err().to_string().contains("nothing was changed"));
        assert!(named_mode("Kernel ", file(), true).is_err());
        assert!(find_driver(Some("no such file.sys".into())).is_err());
    }
}
