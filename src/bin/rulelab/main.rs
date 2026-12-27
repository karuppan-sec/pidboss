//! Development tool: imports public Sigma rules and measures rule quality
//! against recorded attacks and clean machines.

mod convert;
mod expr;
mod fields;
mod keep;
mod kql;
mod spl;

use anyhow::{bail, Context, Result};
use edr::engine::{Alert, Engine, Kind};
use edr::sigma::{self, Level, Rule, RuleSet};
use edr::{live, winlog};
use keep::Corrections;
use serde_yaml_ng::Value as Yaml;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::{fs, thread};

const USAGE: &str = "\
Usage:
  rulelab import <sigma-repo> <out-dir> [--demote <ids.txt>] [--keep <dir>]
      Copies loadable Windows rules into <out-dir>/active and <out-dir>/trial.
  rulelab adopt <any-sigma-dir> <out-dir> --rules <dir>... [--keep <dir>]
      Copies loadable rules that --rules does not hold yet.
  rulelab convert <splunk | microsoft> <their-repo> <out-dir> --rules <dir>... [--keep <dir>]
      Converts their queries to Sigma and lists in report.tsv what cannot be.
      --rules says which rules we have and which fields our events know.
  rulelab samples <sigma-repo> --rules <dir>...
      Checks rules against SigmaHQ's recorded attacks.
  rulelab baseline <evtx-dir> --rules <dir>...
      Counts alerts on logs from clean machines.
  rulelab attacks <evtx-dir> --rules <dir>...
      Lists which attack recordings raise an alert, file by file.
  rulelab hits <evtx-dir> --rules <dir>... --new <dir>...
      Lists each match of the --new rules per log, as tab-separated text: rule,
      log, matches, and how many of those no other rule reports as strongly.
  rulelab matches <events.jsonl> --rules <dir>...
      Lists which rules fire on which line, as tab-separated text: line, level,
      rule, title, and the values that matched.
  rulelab compare-logs <evtx-dir>
      Checks that live log reading and the .evtx reader see the same events.
  rulelab events <file.evtx>
      Prints a log as JSON lines, the format `edr replay` reads.
  rulelab coverage --rules <dir>...
      Lists MITRE ATT&CK techniques covered.

--keep <dir> names the present rules. Those we corrected stay corrected.";

fn main() -> Result<()> {
    let mut words = Vec::new();
    let mut rules = Vec::new();
    let mut new = Vec::new();
    let mut demote = None;
    let mut keep = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--rules" => rules.push(PathBuf::from(args.next().context("--rules needs a folder")?)),
            "--new" => new.push(PathBuf::from(args.next().context("--new needs a folder")?)),
            "--keep" => keep = Some(PathBuf::from(args.next().context("--keep needs a folder")?)),
            "--demote" => demote = Some(args.next().context("--demote needs a file")?),
            _ => words.push(arg),
        }
    }
    let ours = keep.as_deref().map(Corrections::load).transpose()?.unwrap_or_default();
    match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["import", repo, out] => import(Path::new(repo), Path::new(out), demote.as_deref(), &ours),
        ["adopt", dir, out] => adopt(Path::new(dir), Path::new(out), load(&rules)?, &ours),
        ["convert", kind, repo, out] => {
            let known = load(&rules)?;
            convert::run(kind, Path::new(repo), Path::new(out), &rules, &known, ours)
        }
        #[cfg(windows)]
        ["compare-logs", dir] => compare_logs(Path::new(dir)),
        ["samples", repo] => samples(Path::new(repo), load(&rules)?),
        ["baseline", dir] => baseline(Path::new(dir), load(&rules)?),
        ["attacks", dir] => attacks(Path::new(dir), load(&rules)?),
        ["hits", dir] => hits(Path::new(dir), rules, &new),
        ["matches", file] => matches(Path::new(file), load(&rules)?.as_ref()),
        ["events", file] => {
            winlog::read(Path::new(file), 1, |e| println!("{}", serde_json::json!(e)))?;
            Ok(())
        }
        ["coverage"] => coverage(load(&rules)?.as_ref()),
        _ => bail!("{USAGE}"),
    }
}

fn load(dirs: &[PathBuf]) -> Result<Arc<RuleSet>> {
    let mut all = Vec::new();
    for dir in dirs {
        let (rules, errors) = sigma::load_dir(dir)?;
        for (path, error) in errors {
            eprintln!("rejected {}: {error:#}", path.display());
        }
        all.extend(rules);
    }
    if all.is_empty() {
        bail!("no rules loaded; pass --rules <dir>");
    }
    Ok(Arc::new(RuleSet::new(all)))
}

fn import(repo: &Path, out: &Path, demote: Option<&str>, ours: &Corrections) -> Result<()> {
    let demoted: BTreeSet<String> = match demote {
        Some(file) => fs::read_to_string(file)?
            .lines()
            .filter_map(|l| l.split('#').next().map(str::trim))
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
        None => BTreeSet::new(),
    };
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (folder, hunting) in [
        ("rules/windows", false),
        ("rules-emerging-threats", false),
        ("rules-threat-hunting/windows", true),
    ] {
        for path in sigma::rule_files(&repo.join(folder))? {
            let text = ours.apply(fs::read_to_string(&path)?)?;
            let rule = match Rule::parse(&text) {
                Ok(r) => r,
                Err(e) => {
                    let e = e.root_cause().to_string();
                    *counts.entry(format!("skipped: {e}")).or_default() += 1;
                    continue;
                }
            };
            if !winlog::supplies(&rule.category) && !live::supplies(&rule.category) {
                *counts.entry(format!("skipped: no telemetry for {}", rule.category)).or_default() += 1;
                continue;
            }
            if !seen.insert(rule.id.clone()) {
                bail!("duplicate id {} in {}", rule.id, path.display());
            }
            // Only settled, meaningful rules alert by default. The rest are
            // kept for hunting and for promotion once they prove quiet. What we
            // corrected stays on, whatever its authors say about it.
            let active = ours.has(&rule.id)
                || !hunting
                    && matches!(rule.status.as_str(), "stable" | "test")
                    && rule.level >= Level::Medium
                    && !demoted.contains(&rule.id);
            let tier = if active { "active" } else { "trial" };
            let to = out.join(tier).join(rule.category.replace(':', "-"));
            fs::create_dir_all(&to)?;
            fs::write(to.join(path.file_name().context("file name")?), text)?;
            *counts.entry(tier.to_string()).or_default() += 1;
        }
    }
    for (what, n) in counts {
        println!("{n:5}  {what}");
    }
    Ok(())
}

/// Other collections name the fields of a process start as the Security log
/// does, or misspell them. Ours use Sysmon's names.
const PROCESS_FIELDS: [(&str, &str); 4] = [
    ("NewProcessName", "Image"),
    ("ParentProcessName", "ParentImage"),
    ("OriginalFilename", "OriginalFileName"),
    ("Commandline", "CommandLine"),
];

/// Takes over the usable rules of any Sigma collection that `known` lacks.
fn adopt(dir: &Path, out: &Path, known: Arc<RuleSet>, ours: &Corrections) -> Result<()> {
    let mut ids: BTreeSet<String> = known.rules().iter().map(|r| r.id.clone()).collect();
    let mut titles: BTreeSet<String> = known.rules().iter().map(|r| r.title.to_lowercase()).collect();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for path in sigma::rule_files(dir)? {
        let mut text = fs::read_to_string(&path)?;
        if text.contains("category: process_creation") {
            for (theirs, ours) in PROCESS_FIELDS {
                for end in ["|", ":"] {
                    text = text.replace(&format!(" {theirs}{end}"), &format!(" {ours}{end}"));
                }
            }
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).context("file name")?;
        let name: String = stem
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c.to_ascii_lowercase() } else { '_' })
            .take(70)
            .collect();
        for level in ["Informational", "Low", "Medium", "High", "Critical"] {
            text = text.replace(&format!("\nlevel: {level}"), &format!("\nlevel: {}", level.to_lowercase()));
        }
        if !text.starts_with("id:") && !text.contains("\nid:") {
            let source = out.file_name().and_then(|s| s.to_str()).unwrap_or("adopted");
            text = format!("id: {source}-{name}\n{text}");
        }
        let text = ours.apply(text)?;
        let outcome = match Rule::parse(&text) {
            Err(e) => format!("skipped: {}", e.root_cause()),
            Ok(r) if !winlog::supplies(&r.category) && !live::supplies(&r.category) => {
                format!("skipped: no telemetry for {}", r.category)
            }
            Ok(r) if ids.contains(&r.id) || !titles.insert(r.title.to_lowercase()) => {
                "skipped: already have it".into()
            }
            Ok(r) => {
                let to = out.join(r.category.replace(':', "-"));
                fs::create_dir_all(&to)?;
                fs::write(to.join(format!("{name}.yml")), text)?;
                ids.insert(r.id);
                "adopted".into()
            }
        };
        *counts.entry(outcome).or_default() += 1;
    }
    for (what, n) in counts {
        println!("{n:5}  {what}");
    }
    Ok(())
}

#[cfg(windows)]
/// Reads each log twice: with our own parser, and rendered by Windows as live
/// records are. Values are compared as text, because XML knows no numbers.
fn compare_logs(dir: &Path) -> Result<()> {
    type Plain = (u64, String, BTreeMap<String, String>);
    fn plain(e: edr::event::Event) -> Plain {
        let fields = e.fields.keys().filter_map(|k| Some((k.clone(), e.text(k)?.into_owned())));
        (e.ts, e.category.clone(), fields.collect())
    }
    let (mut files, mut events, mut unreadable) = (0, 0, 0);
    let mut differences: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for path in log_files(dir)?.iter().filter(|p| p.extension().is_some_and(|e| e == "evtx")) {
        let (mut ours, mut theirs) = (Vec::new(), Vec::new());
        let read = winlog::read(path, 1, |e| ours.push(plain(e)))
            .and_then(|_| live::logs::read_file(path, |e| theirs.push(plain(e))));
        if read.is_err() {
            unreadable += 1;
            continue;
        }
        files += 1;
        events += ours.len();
        let mut differ = |what: String, example: String| {
            differences.entry(what).or_insert((0, example)).0 += 1;
        };
        if ours.len() != theirs.len() {
            differ("number of events".into(), format!("{} vs {} in {}", ours.len(), theirs.len(), path.display()));
            continue;
        }
        for (a, b) in ours.iter().zip(&theirs) {
            if (a.0, &a.1) != (b.0, &b.1) {
                differ("time or category".into(), format!("{} {} vs {} {}", a.0, a.1, b.0, b.1));
            }
            for name in a.2.keys().chain(b.2.keys()).collect::<BTreeSet<_>>() {
                if a.2.get(name) != b.2.get(name) {
                    let example: String = format!("{:?} vs {:?}", a.2.get(name), b.2.get(name)).chars().take(200).collect();
                    differ(format!("field {name} in {}", a.1), example);
                }
            }
        }
    }
    for (what, (n, example)) in &differences {
        println!("{n:6}  {what}: {example}");
    }
    println!("{files} logs, {events} events, {unreadable} unreadable, {} kinds of difference", differences.len());
    Ok(())
}

/// Runs `work` over `items` on all but two cores.
fn parallel<'a, T: Sync, R: Send>(items: &'a [T], work: impl Fn(&'a T) -> R + Sync) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let results = Mutex::new(Vec::new());
    let workers = thread::available_parallelism().map_or(2, |n| n.get().saturating_sub(2).max(1));
    thread::scope(|s| {
        for _ in 0..workers.min(items.len()) {
            s.spawn(|| {
                while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let r = work(item);
                    results.lock().unwrap().push(r);
                }
            });
        }
    });
    results.into_inner().unwrap()
}

fn log_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).with_context(|| format!("reading {}", d.display()))? {
            let path = entry?.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| ["evtx", "json", "log", "xml"].iter().any(|k| e == *k)) {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

struct Sample {
    id: String,
    expected: u64,
    file: PathBuf,
}

fn sample_list(repo: &Path) -> Result<Vec<Sample>> {
    let mut out = Vec::new();
    for info in sigma::rule_files(&repo.join("regression_data"))? {
        if info.file_name().is_none_or(|n| n != "info.yml") {
            continue;
        }
        let doc: Yaml = serde_yaml_ng::from_str(&fs::read_to_string(&info)?)?;
        for test in doc["regression_tests_info"].as_sequence().into_iter().flatten() {
            let path = test["path"].as_str().unwrap_or("");
            if test["type"].as_str() != Some("evtx") {
                continue;
            }
            let file = repo.join(path);
            let id = file.file_stem().context("sample name")?.to_string_lossy().into_owned();
            out.push(Sample { id, expected: test["match_count"].as_u64().unwrap_or(1), file });
        }
    }
    Ok(out)
}

fn samples(repo: &Path, rules: Arc<RuleSet>) -> Result<()> {
    let loaded: HashMap<&str, &Rule> = rules.rules().iter().map(|r| (r.id.as_str(), r)).collect();
    let list = sample_list(repo)?;
    let results = parallel(&list, |sample| {
        let mut hits = 0;
        let mut alerts: Vec<Alert> = Vec::new();
        let mut engine = Engine::new(Arc::clone(&rules));
        let read = winlog::read(&sample.file, 1, |event| {
            hits += rules.matching(&event).iter().filter(|(r, _)| r.id == sample.id).count() as u64;
            alerts.extend(engine.process(event));
        });
        (sample, read, hits, alerts)
    });

    let (mut exact, mut missed, mut unreadable, mut absent, mut noticed) = (0, vec![], 0, 0, 0);
    let mut unnoticed = Vec::new();
    for (sample, read, hits, alerts) in &results {
        if let Err(e) = read {
            unreadable += 1;
            eprintln!("unreadable {}: {e:#}", sample.id);
            continue;
        }
        if alerts.is_empty() {
            unnoticed.push(sample.id.as_str());
        } else {
            noticed += 1;
        }
        match loaded.get(sample.id.as_str()) {
            None => absent += 1,
            Some(_) if *hits == sample.expected => exact += 1,
            Some(r) => missed.push(format!("{} ({}) expected {} got {hits}", r.title, r.id, sample.expected)),
        }
    }
    let readable = results.len() - unreadable;
    println!("{} recorded attacks, {unreadable} unreadable", results.len());
    println!("rule-by-rule: {exact} correct, {} wrong, {absent} for rules not loaded", missed.len());
    missed.sort();
    missed.iter().for_each(|m| println!("  wrong: {m}"));
    println!("overall: {noticed} of {readable} attacks raised at least one alert");
    if unnoticed.len() <= 60 {
        unnoticed.sort();
        unnoticed.iter().for_each(|m| println!("  silent: {m}"));
    }
    Ok(())
}

fn attacks(dir: &Path, rules: Arc<RuleSet>) -> Result<()> {
    let files = log_files(dir)?;
    let mut results = parallel(&files, |file| {
        let mut engine = Engine::new(Arc::clone(&rules));
        let mut found: BTreeMap<String, Level> = BTreeMap::new();
        let read = winlog::read(file, 1, |event| {
            for a in engine.process(event) {
                found.insert(a.title, a.level);
            }
        });
        (file, read, found)
    });
    results.sort_by_key(|(file, ..)| *file);
    let (mut readable, mut any, mut strong) = (0, 0, 0);
    for (file, read, found) in &results {
        let name = file.strip_prefix(dir).unwrap_or(file).display();
        match read {
            Ok((0, _)) | Err(_) => {
                println!("UNREADABLE {name}");
                continue;
            }
            Ok(_) => readable += 1,
        }
        any += !found.is_empty() as usize;
        strong += found.values().any(|l| *l >= Level::High) as usize;
        let Some(top) = found.values().max() else {
            println!("SILENT {name}");
            continue;
        };
        println!("{top:?} {name}");
        for (title, level) in found {
            println!("    {level:?} {title}");
        }
    }
    println!("{any} of {readable} recordings raised an alert, {strong} at high or critical level");
    Ok(())
}

fn hits(dir: &Path, rules: Vec<PathBuf>, new: &[PathBuf]) -> Result<()> {
    let fresh: BTreeSet<String> = load(new)?.rules().iter().map(|r| r.id.clone()).collect();
    let all = load(&[rules, new.to_vec()].concat())?;
    let mut files = log_files(dir)?;
    files.sort_by_key(|f| std::cmp::Reverse(fs::metadata(f).map_or(0, |m| m.len())));
    let results = parallel(&files, |file| {
        let mut engine = Engine::new(Arc::clone(&all));
        engine.keep_repeats = true;
        let mut found: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let read = winlog::read(file, 1, |event| {
            let alerts: Vec<Alert> =
                engine.process(event).into_iter().filter(|a| a.kind == Kind::Rule).collect();
            let (ours, known): (Vec<_>, Vec<_>) = alerts.iter().partition(|a| fresh.contains(&a.rule_id));
            for a in ours {
                let row = found.entry(a.rule_id.clone()).or_default();
                row.0 += 1;
                row.1 += usize::from(!known.iter().any(|k| k.level >= a.level));
            }
        });
        (file, read, found)
    });
    let mut records = 0;
    for (file, read, found) in results {
        let name = file.strip_prefix(dir).unwrap_or(file).to_string_lossy().replace('\\', "/");
        match read {
            Ok((good, _)) => records += good,
            Err(e) => eprintln!("unreadable {name}: {e:#}"),
        }
        for (rule, (n, alone)) in found {
            println!("{rule}\t{name}\t{n}\t{alone}");
        }
    }
    eprintln!("{} logs, {records} records", files.len());
    Ok(())
}

fn matches(file: &Path, rules: &RuleSet) -> Result<()> {
    for (i, line) in fs::read_to_string(file)?.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let event = serde_json::from_str(line).with_context(|| format!("line {}", i + 1))?;
        for (rule, why) in rules.matching(&event) {
            let why = why.join("; ").replace(['\t', '\r', '\n'], " ");
            println!("{}\t{:?}\t{}\t{}\t{why}", i + 1, rule.level, rule.id, rule.title);
        }
    }
    Ok(())
}

fn baseline(dir: &Path, rules: Arc<RuleSet>) -> Result<()> {
    let mut files = log_files(dir)?;
    // Longest first, so one big log does not hold up the end of the run.
    files.sort_by_key(|f| std::cmp::Reverse(fs::metadata(f).map_or(0, |m| m.len())));
    let results = parallel(&files, |file| {
        let mut engine = Engine::new(Arc::clone(&rules));
        let mut alerts = Vec::new();
        let read = winlog::read(file, 4, |event| alerts.extend(engine.process(event)));
        (file, read, engine.events, alerts)
    });

    let (mut records, mut damaged, mut events, mut incidents) = (0, 0, 0, Vec::new());
    let mut by_rule: BTreeMap<String, (Alert, BTreeMap<String, usize>)> = BTreeMap::new();
    for (file, read, seen, alerts) in results {
        match read {
            Ok((good, bad)) => {
                records += good;
                damaged += bad;
            }
            Err(e) => eprintln!("unreadable {}: {e:#}", file.display()),
        }
        events += seen;
        for alert in alerts {
            if alert.kind == Kind::Incident {
                incidents.push(alert);
            } else {
                let image = alert.image.clone();
                let row = by_rule.entry(alert.rule_id.clone()).or_insert((alert, BTreeMap::new()));
                *row.1.entry(image).or_default() += 1;
            }
        }
    }
    let total: usize = by_rule.values().flat_map(|(_, images)| images.values()).sum();
    println!(
        "{} files, {records} records ({damaged} damaged), {events} events: {total} alerts from {} rules, {} incidents",
        files.len(),
        by_rule.len(),
        incidents.len()
    );
    let mut rows: Vec<_> =
        by_rule.into_values().map(|(a, images)| (images.values().sum::<usize>(), a, images)).collect();
    rows.sort_by_key(|(n, ..)| std::cmp::Reverse(*n));
    for (n, a, images) in rows {
        println!("{n:6}  {:?}  {}  {}", a.level, a.rule_id, a.title);
        println!("        e.g. {}", a.why.join(" | ").chars().take(260).collect::<String>());
        let mut images: Vec<_> = images.into_iter().filter(|(i, _)| !i.is_empty()).collect();
        images.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        for (image, n) in images.into_iter().take(6) {
            println!("        {n:4} x {image}");
        }
    }
    for i in incidents {
        println!("INCIDENT {}: {}", i.image, i.why.join("; "));
    }
    Ok(())
}

fn coverage(rules: &RuleSet) -> Result<()> {
    let mut techniques: BTreeMap<String, usize> = BTreeMap::new();
    let mut tactics: BTreeMap<String, usize> = BTreeMap::new();
    let mut untagged = 0;
    for rule in rules.rules() {
        let tags: BTreeSet<_> =
            rule.tags.iter().filter_map(|t| t.strip_prefix("attack.")).collect();
        let is_technique =
            |t: &str| t.starts_with('t') && t[1..].starts_with(|c: char| c.is_ascii_digit());
        untagged += !tags.iter().any(|t| is_technique(t)) as usize;
        for t in tags {
            if is_technique(t) {
                *techniques.entry(t.to_uppercase()).or_default() += 1;
            } else if !t.starts_with(|c: char| "gs".contains(c)) || !t[1..].starts_with(|c: char| c.is_ascii_digit()) {
                *tactics.entry(t.replace('_', "-")).or_default() += 1;
            }
        }
    }
    let parents: BTreeSet<_> = techniques.keys().map(|t| t.split('.').next().unwrap()).collect();
    println!(
        "{} rules cover {} techniques ({} counting sub-techniques); {untagged} rules have no technique",
        rules.rules().len(),
        parents.len(),
        techniques.len()
    );
    for (t, n) in &tactics {
        println!("{n:5}  {t}");
    }
    println!("{}", techniques.iter().map(|(t, n)| format!("{t}:{n}")).collect::<Vec<_>>().join(" "));
    Ok(())
}
