use anyhow::{bail, Context, Result};
use edr::engine::{Alert, Engine, Kind};
use edr::event::Event;
use edr::live::{self, selftest, Live, Summary};
use edr::report::{Membership, Reporter};
use edr::respond;
use edr::service::{self, Mode};
use edr::sigma::{self, Rule, RuleSet};
use edr::winlog;
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

const USAGE: &str = "\
PIDboss (alpha): watches this PC and warns. It acts only on orders
from the portal.

Usage:
  edr watch [--for <seconds>] [--record <file>] [--offline] [--rules <dir>] [--json]
  edr self-test
  edr enroll <code>
  edr install [--mode <user | kernel>] [--driver <pidboss.sys>] [--rules <dir>]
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

uninstall removes the service and ends an isolation. release only ends the
isolation, for when the server cannot be reached.

remote allow lets the portal run any PowerShell command here, with full rights.
Without it, the portal's commands can only look.

The rules folder defaults to ./rules.";

fn main() -> Result<()> {
    let mut chosen_rules: Option<PathBuf> = None;
    let mut json = false;
    let mut limit = None;
    let mut record = None;
    let mut offline = false;
    let mut report: Option<PathBuf> = None;
    let mut mode: Option<String> = None;
    let mut driver: Option<PathBuf> = None;
    let mut words = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rules" => chosen_rules = Some(args.next().context("--rules needs a folder")?.into()),
            "--json" => json = true,
            "--offline" => offline = true,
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
             To use this command, first run: Stop-Service EdrSensor"
        ),
        ["watch"] => watch(&rules_dir, follow, json, limit, record.as_deref(), report.as_deref()),
        ["self-test"] => self_test(),
        [selftest::HELPER, _] => selftest::helper(),
        ["replay", source] => replay(source, &rules_dir, follow, json, report.as_deref()),
        ["scan-log", file] => scan_log(Path::new(file), &rules_dir, json),
        ["enroll", code] => enroll(code, report.as_deref()),
        ["install"] => install(&rules_dir, mode.as_deref(), driver),
        ["mode", choice] => change_mode(choice, driver),
        ["uninstall"] => {
            // Nobody could end the isolation from the portal any more.
            respond::isolate::release().context("putting this PC back on the network")?;
            respond::remote::allow_run(false)?;
            service::uninstall()?;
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
        [service::COMMAND] => {
            service::run(|rules| watch(rules, true, false, None, None, Some(&Membership::default_path())))
        }
        ["check-rules"] => {
            let (rules, bad) = load(&rules_dir)?;
            for r in rules.iter().filter(|r| !r.tested) {
                eprintln!("warning: {} has no match and ignore tests", r.id);
            }
            println!("{} rules loaded, {bad} rejected", rules.len());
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

fn install(rules_dir: &Path, mode: Option<&str>, driver: Option<PathBuf>) -> Result<()> {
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
    let mode = service::install(rules_dir, &mode)?;
    println!("The service runs from {} and starts with Windows.", service::folder().display());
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
    let mut session = Session::start(rules_dir, follow, json, report)?;
    let mut record = match record {
        Some(path) => Some(BufWriter::new(
            File::create(path).with_context(|| format!("creating {}", path.display()))?,
        )),
        None => None,
    };
    let mut watched = session.wanted();
    let mut live = Live::start(&watched)?;
    let (all, mut fed) = session.coverage(|category| live.supplies(category));
    eprintln!("Watching this PC with {fed} of {all} rules. Press Ctrl+C to stop.");
    explain_gaps(&session, &live, all - fed);

    let start = Instant::now();
    let started = SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as u64);
    // Counted by earlier sessions, if new rules needed another one.
    let mut before = Summary { seen: 0, lost: 0, unnamed: 0 };
    let cpu_before = live::cpu_time();
    let load = |start: Instant| {
        (live::cpu_time() - cpu_before).as_secs_f64() / start.elapsed().as_secs_f64() * 100.0
    };
    let mut lost = 0;
    let mut checked: Option<Instant> = None;
    while !live.stopping() && limit.is_none_or(|l| start.elapsed() < l) {
        if let Some(event) = live.wait() {
            if let Some(file) = &mut record {
                serde_json::to_writer(&mut *file, &event)?;
                file.write_all(b"\n")?;
            }
            session.handle(event);
        }
        session.tell(SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as u64));
        if session.follow() {
            let wanted = session.wanted();
            // Starting anew misses events for a moment, so only if it helps.
            if live.lacks(&wanted) {
                let s = live.stop()?;
                before = before + s;
                watched.extend(wanted);
                live = Live::start(&watched)?;
            }
            let all;
            (all, fed) = session.coverage(|category| live.supplies(category));
            eprintln!("The server changed the rules: now {fed} of {all}.");
            checked = None;
        }
        if checked.is_none_or(|c| c.elapsed() > Duration::from_secs(30)) {
            checked = Some(Instant::now());
            let summary = before + live.summary();
            let blind: Vec<_> = session.wanted().into_iter().filter(|c| !live.supplies(c)).collect();
            session.status(serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "started": started,
                "rules": fed,
                "policy": session.policy,
                "rejected": session.rejected,
                "blind": blind,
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
    eprintln!(
        "{time} s, {} raw events, {cpu:.1}% of one processor core, {} registry changes without a name",
        s.seen,
        s.unnamed
    );
    Ok(())
}

/// Says which rules wait for data this PC does not record, and why.
fn explain_gaps(session: &Session, live: &Live, idle: usize) {
    let (_, scripts) = session.coverage(|c| c == "ps_script");
    if scripts > 0 && !live.logs.all_scripts {
        eprintln!("PowerShell records only scripts it finds suspicious; {scripts} rules see just those.");
    }
    if idle == 0 {
        return;
    }
    eprintln!("{idle} rules get no data here. Most need Sysmon or a driver.");
    for (channel, service) in &live.logs.switched_off {
        let (_, n) = session.coverage(|c| c.strip_prefix("service:") == Some(service));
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
    fn coverage(&self, supplies: impl Fn(&str) -> bool) -> (usize, usize) {
        let rules = self.engine.rules();
        (rules.len(), rules.iter().filter(|r| r.categories().into_iter().any(&supplies)).count())
    }

    fn handle(&mut self, event: Event) {
        for alert in self.engine.process(event) {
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
