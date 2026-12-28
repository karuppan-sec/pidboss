use crate::behavior::MassRename;
use crate::event::Event;
use crate::policy::{Tuning, Verdict};
use crate::proctree::{Proc, ProcId, ProcessTree};
use crate::sigma::{Level, Rule, RuleSet, Tallies, TREE};
use crate::story::{self, About, Stories, Story};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

const DEDUP_MS: u64 = 60_000;
/// A process that keeps doing the same to the same program is told once in
/// this time. Process Explorer opens every program every second.
const HABIT_MS: u64 = 60 * 60_000;
/// Rules on trial may be noisy, and nobody waits for their matches.
const QUIET_DEDUP_MS: u64 = 60 * 60_000;
/// The one detection that is part of the engine rather than a rule.
pub const MASS_RENAME: &str = "behavior-mass-rename";
pub const MASS_RENAME_TITLE: &str = "Many files given the same new extension";
const INCIDENT_SCORE: u32 = 100;
const PRUNE_EVERY: u64 = 4_096;
/// The process tree numbers processes from 1.
const NO_PROCESS: ProcId = 0;

/// Fields that say most about a log record.
const TELLING: [&str; 14] = [
    "ThreatName",
    "Path",
    "ScriptBlockText",
    "ServiceName",
    "ImagePath",
    "TaskName",
    "RuleName",
    "ApplicationPath",
    "NewValue",
    "TargetUserName",
    "IpAddress",
    "WorkstationName",
    "ProcessName",
    "Data",
];
/// Fields that describe the logging, not what happened.
const BOILERPLATE: [&str; 8] =
    ["Channel", "Computer", "Keywords", "Level", "Opcode", "Provider_Name", "Task", "Version"];
/// Limits what one alert may quote from a log record.
const RECORD_LINES: usize = 40;
const RECORD_CHARS: usize = 300;

/// Windows processes that start almost everything. Grouping alerts under them
/// would merge unrelated activity, so an incident begins just below them. Full
/// paths, so a look-alike in another folder does not qualify.
const SYSTEM_ROOTS: [&str; 9] = [
    r"c:\windows\explorer.exe",
    r"c:\windows\system32\services.exe",
    r"c:\windows\system32\svchost.exe",
    r"c:\windows\system32\winlogon.exe",
    r"c:\windows\system32\userinit.exe",
    r"c:\windows\system32\wininit.exe",
    r"c:\windows\system32\smss.exe",
    r"c:\windows\system32\sihost.exe",
    r"c:\windows\system32\wbem\wmiprvse.exe",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A Sigma rule matched one event.
    Rule,
    /// A stateful detector matched a series of events.
    Behavior,
    /// Alerts in one process tree added up.
    Incident,
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub ts: u64,
    pub kind: Kind,
    pub rule_id: String,
    pub title: String,
    pub level: Level,
    pub tags: Vec<String>,
    /// Who wrote the rule.
    pub author: Option<String>,
    pub pid: Option<u32>,
    pub image: String,
    pub command_line: String,
    /// Shared by all alerts that would count towards the same incident.
    pub tree: Option<String>,
    /// The process itself, as its tree's [`Story`] names it.
    pub process: Option<String>,
    /// Process images from the oldest known ancestor down to this process.
    pub lineage: Vec<String>,
    /// What triggered the alert, in readable form.
    pub why: Vec<String>,
    /// What a log record says, most telling first, if no process is known.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub record: Vec<String>,
    /// Only for the record: the rule is on trial.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub quiet: bool,
}

#[derive(Default)]
struct Incident {
    /// Highest points seen per ATT&CK technique.
    points: HashMap<String, u32>,
    titles: Vec<String>,
    reported: bool,
}

#[derive(Default)]
pub struct Engine {
    rules: Arc<RuleSet>,
    tree: ProcessTree,
    mass_rename: MassRename,
    /// For rules that ask how many events there are.
    tallies: Tallies,
    /// Until when the same alert counts as a repeat.
    repeats: HashMap<(String, ProcId, String), u64>,
    incidents: HashMap<ProcId, Incident>,
    stories: Stories,
    tuning: Tuning,
    /// How many matches each exception of the portal has hidden.
    pub excepted: BTreeMap<i64, u64>,
    pub events: u64,
    /// Repeats of an alert by the same process or its twins, not reported.
    pub suppressed: u64,
    /// For testing rules: reports every match, also repeats.
    pub keep_repeats: bool,
}

impl Engine {
    pub fn new(rules: Arc<RuleSet>) -> Self {
        Engine { rules, ..Default::default() }
    }

    /// Changes the rules without forgetting what happened so far.
    pub fn set_rules(&mut self, rules: Arc<RuleSet>) {
        // What a changed rule counted under its old text says nothing.
        let texts = |set: &RuleSet| -> HashMap<String, String> {
            set.rules().iter().filter(|r| r.count.is_some()).map(|r| (r.id.clone(), format!("{r:?}"))).collect()
        };
        let (old, new) = (texts(&self.rules), texts(&rules));
        self.tallies.retain(|rule| old.get(rule) == new.get(rule));
        self.rules = rules;
    }

    pub fn set_tuning(&mut self, tuning: Tuning) {
        self.excepted.retain(|id, _| tuning.exceptions.iter().any(|e| e.id == *id));
        // What a rule recorded on trial must not hold back its first alert.
        let same = |rule: &str| !self.tuning.quiet.contains(rule) || tuning.quiet.contains(rule);
        self.repeats.retain(|(rule, ..), _| same(rule));
        self.tallies.retain(same);
        self.tuning = tuning;
    }

    pub fn rules(&self) -> &[Rule] {
        self.rules.rules()
    }

    pub fn process(&mut self, event: Event) -> Vec<Alert> {
        self.process_with(event, |_| false)
    }

    /// Where a rule cannot decide, `look_closer` may add to the event what the
    /// rule needs to know. It tells whether it did.
    pub fn process_with(&mut self, mut event: Event, mut look_closer: impl FnMut(&mut Event) -> bool) -> Vec<Alert> {
        self.events += 1;
        let proc = self.track(&mut event);

        let mut found: Vec<Alert> = Vec::new();
        let rules = Arc::clone(&self.rules);
        let (mut hits, mut open) = rules.judge(&event);
        while open && look_closer(&mut event) {
            (hits, open) = rules.judge(&event);
        }
        let mut all = String::new();
        let mut shown = Vec::new();
        if proc.is_none() && !hits.is_empty() {
            let record = record(&event);
            all = record.join("\n");
            shown = record.iter().take(RECORD_LINES).map(|line| line.chars().take(RECORD_CHARS).collect()).collect();
        }
        // These are told once for each group that was counted, and not again
        // for a while. Any further check for repeats would mix up the groups.
        let mut counted_rules: Vec<&str> = Vec::new();
        for (rule, mut why) in hits {
            // A rule may say only who it was, and not what was done to whom.
            for field in essence(&event.category) {
                let start = format!("{field} = ");
                if let Some(value) = event.text(field).filter(|_| !why.iter().any(|w| w.starts_with(&start))) {
                    why.push(start + if value.is_empty() { "(empty)" } else { &value });
                }
            }
            let mut alert = Alert {
                kind: Kind::Rule,
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                level: rule.level,
                tags: rule.tags.clone(),
                author: rule.author.clone(),
                why,
                record: shown.clone(),
                ..self.context(&event, proc)
            };
            if let Some(count) = &rule.count {
                // What is known to be harmless must not add up to an alert, nor
                // keep the rule from telling about the rest.
                match self.tuning.judge(&mut alert) {
                    Verdict::Alert | Verdict::Record => {}
                    Verdict::Excepted(id) => {
                        *self.excepted.entry(id).or_default() += 1;
                        continue;
                    }
                    Verdict::Drop => continue,
                }
                // Not a standard Sigma field either: everything that one
                // program set off, however many shells are in between.
                if let Some(p) = proc.filter(|_| count.by.iter().any(|f| f == TREE)) {
                    let tree = self.tree_name(self.incident_root(p)).unwrap_or_default();
                    event.fields.insert(TREE.into(), tree.into());
                }
                let Some(mut counted) = self.tallies.add(&rule.id, count, &event) else { continue };
                counted.retain(|line| !line.starts_with(TREE) && !alert.why.contains(line));
                alert.why.splice(0..0, counted);
                counted_rules.push(&rule.id);
            }
            found.push(alert);
        }
        if let Some(why) = proc.and_then(|p| self.mass_rename.observe(p, &event)) {
            found.push(Alert {
                kind: Kind::Behavior,
                rule_id: MASS_RENAME.into(),
                title: MASS_RENAME_TITLE.into(),
                level: Level::Critical,
                tags: vec!["attack.impact".into(), "attack.t1486".into()],
                why: vec![why],
                ..self.context(&event, proc)
            });
        }

        found.retain_mut(|alert| match self.tuning.judge(alert) {
            Verdict::Alert => true,
            Verdict::Record => {
                alert.quiet = true;
                true
            }
            Verdict::Excepted(id) => {
                *self.excepted.entry(id).or_default() += 1;
                false
            }
            Verdict::Drop => false,
        });
        let habit = !essence(&event.category).is_empty();
        let told_once = |a: &Alert| counted_rules.contains(&a.rule_id.as_str());
        if proc.is_none() {
            found.retain(|a| {
                if told_once(a) {
                    return true;
                }
                if habit {
                    let who = format!("{:?} {}\n{}", a.pid, a.image, a.why.join("\n"));
                    return self.is_news((a.rule_id.clone(), NO_PROCESS, who), a, HABIT_MS);
                }
                self.is_new((a.rule_id.clone(), NO_PROCESS, all.clone()), a)
            });
        }
        if let Some(p) = proc {
            // A browser starts many copies of itself, and one alert for all of
            // them is enough: same parent and same image is a repeat.
            let family = self.family(p);
            if habit {
                found.retain(|a| told_once(a) || self.is_news((a.rule_id.clone(), p, a.why.join("\n").to_lowercase()), a, HABIT_MS));
            }
            found.retain(|a| {
                let image = family.1.clone().unwrap_or_else(|| a.image.to_lowercase());
                told_once(a) || self.is_new((a.rule_id.clone(), family.0, image), a)
            });
            let incidents: Vec<Alert> =
                found.iter().filter(|a| !a.quiet).filter_map(|a| self.score(a, p)).collect();
            found.extend(incidents);
            if found.iter().any(|a| !a.quiet) {
                let root = self.incident_root(p);
                self.stories.follow(root, p, event.ts);
            }
        }
        if event.category == "process_termination" {
            if let Some(p) = proc {
                self.tree.exit(p, event.ts);
            }
        }
        if self.events.is_multiple_of(PRUNE_EVERY) {
            self.prune(event.ts);
        }
        found
    }

    /// The process trees with alerts, as far as there is something new to tell.
    pub fn stories(&mut self, now: u64) -> Vec<Story> {
        self.stories.due(&self.tree, now)
    }

    /// Updates the process tree and adds process context to the event.
    fn track(&mut self, event: &mut Event) -> Option<ProcId> {
        // In raw log channels, what a process ID refers to varies by event.
        if event.category.starts_with("service:") {
            return None;
        }
        let text = |f: &str| event.text(f).map(|t| t.into_owned());
        let pid = event.number("ProcessId").or_else(|| event.number("SourceProcessId"))?;
        let image = text("Image").or_else(|| text("SourceImage"));
        let command_line = text("CommandLine");

        let started = image.as_deref().and_then(|i| self.tree.just_started(pid, event.ts, i));
        // Live monitoring first reports what is already running, so that later
        // events have their full history. No rule looks at those reports.
        let start = matches!(event.category.as_str(), "process_creation" | "process_running");
        let id = if let (true, Some(known)) = (start, started) {
            known
        } else if start {
            let parent = event.number("ParentProcessId").and_then(|ppid| {
                self.tree.resolve(
                    ppid,
                    event.ts,
                    text("ParentImage").as_deref(),
                    text("ParentCommandLine").as_deref(),
                )
            });
            self.tree.create(
                pid,
                event.ts,
                image.as_deref().unwrap_or(""),
                command_line.as_deref().unwrap_or(""),
                parent,
            )
        } else {
            self.tree.resolve(pid, event.ts, image.as_deref(), command_line.as_deref())?
        };

        // What one process did to another.
        if matches!(event.category.as_str(), "process_access" | "create_remote_thread") {
            let target = event.number("TargetProcessId").and_then(|pid| self.tree.resolve(pid, event.ts, None, None));
            if let Some(target) = target.and_then(|t| self.tree.get(t)) {
                event.set_default("TargetImage", &target.image);
                event.set_default("TargetUser", &target.about.user);
                if let Some(parent) = target.parent.and_then(|p| self.tree.get(p)) {
                    event.set_default("TargetParentProcessId", &parent.pid.to_string());
                }
            }
            if let Some(p) = self.tree.get(id) {
                event.set_default("SourceImage", &p.image);
                event.set_default("SourceUser", &p.about.user);
                event.set_default("SourceCommandLine", &p.command_line);
            }
        }
        // Not a standard field either: the process that really made the call.
        let creator = event.number("CreatorProcessId");
        let creator = creator.and_then(|pid| self.tree.resolve(pid, event.ts, None, None));
        if let Some(creator) = creator.and_then(|c| self.tree.get(c)) {
            event.set_default("CreatorImage", &creator.image);
        }
        if let Some(p) = self.tree.get_mut(id) {
            if start && started.is_none() {
                p.about = About::new(event);
                p.seen_start = event.category == "process_creation";
            }
            p.doings.note(event);
        }
        let ancestors = self.tree.ancestors(id);
        if let Some(p) = self.tree.get(id) {
            event.set_default("Image", &p.image);
            event.set_default("CommandLine", &p.command_line);
        }
        if let Some(parent) = ancestors.first() {
            event.set_default("ParentImage", &parent.image);
            event.set_default("ParentCommandLine", &parent.command_line);
        }
        if let Some(above) = ancestors.get(1) {
            event.set_default("GrandParentImage", &above.image);
        }
        // Not a standard Sigma field. Every entry ends with '|', so rules can
        // match a whole file name with `AncestorImages|contains: '\x.exe|'`.
        let chain: String = ancestors.iter().map(|p| format!("{}|", p.image)).collect();
        event.set_default("AncestorImages", &chain);
        Some(id)
    }

    /// An alert with only the event and process details filled in.
    fn context(&self, event: &Event, proc: Option<ProcId>) -> Alert {
        let text = |f: &str| event.text(f).map(|t| t.into_owned()).unwrap_or_default();
        Alert {
            ts: event.ts,
            kind: Kind::Rule,
            rule_id: String::new(),
            title: String::new(),
            level: Level::Informational,
            tags: Vec::new(),
            author: None,
            pid: event.number("ProcessId").or_else(|| event.number("SourceProcessId")),
            image: event.text("Image").map_or_else(|| text("SourceImage"), |t| t.into_owned()),
            command_line: text("CommandLine"),
            tree: proc.and_then(|p| self.tree_name(self.incident_root(p))),
            process: proc.and_then(|p| self.tree_name(p)),
            lineage: proc.map(|p| self.lineage(p)).unwrap_or_default(),
            why: Vec::new(),
            record: Vec::new(),
            quiet: false,
        }
    }

    /// Whose copies count as one, and as which program. `net` hands every
    /// command on to `net1`, which would raise each alert a second time.
    fn family(&self, id: ProcId) -> (ProcId, Option<String>) {
        let parent = |id: ProcId| self.tree.get(id).and_then(|p| p.parent);
        let is = |id: ProcId, name: &str| self.tree.get(id).is_some_and(|p| p.image.to_lowercase().ends_with(name));
        let Some(above) = parent(id) else { return (id, None) };
        if is(id, r"\net1.exe") && is(above, r"\net.exe") {
            let image = self.tree.get(above).map(|p| p.image.to_lowercase());
            return (parent(above).unwrap_or(above), image);
        }
        (above, None)
    }

    fn lineage(&self, id: ProcId) -> Vec<String> {
        let mut out: Vec<String> =
            self.tree.ancestors(id).iter().rev().map(|p| p.image.clone()).collect();
        out.extend(self.tree.get(id).map(|p| p.image.clone()));
        out
    }

    /// Whether this is the first such alert in a while.
    fn is_new(&mut self, key: (String, ProcId, String), alert: &Alert) -> bool {
        self.is_news(key, alert, DEDUP_MS)
    }

    fn is_news(&mut self, key: (String, ProcId, String), alert: &Alert, pause: u64) -> bool {
        let repeat = !self.keep_repeats && self.repeats.get(&key).is_some_and(|until| alert.ts < *until);
        if repeat {
            self.suppressed += 1;
        } else {
            let pause = if alert.quiet { QUIET_DEDUP_MS } else { pause };
            self.repeats.insert(key, alert.ts + pause);
        }
        !repeat
    }

    /// Adds an alert to its process tree's score. Returns an incident the first
    /// time the score crosses the threshold.
    ///
    /// Each ATT&CK technique counts once, at its highest level. Several rules
    /// often describe the same action, and agreeing with each other does not
    /// make it more suspicious. Different techniques in one tree do.
    fn score(&mut self, alert: &Alert, proc: ProcId) -> Option<Alert> {
        let points = match alert.level {
            Level::Informational => 0,
            Level::Low => 10,
            Level::Medium => 30,
            Level::High => 60,
            Level::Critical => 100,
        };
        let top = self.incident_root(proc);
        let incident = self.incidents.entry(top).or_default();
        let best = incident.points.entry(technique(alert)).or_default();
        *best = points.max(*best);
        if !incident.titles.contains(&alert.title) {
            incident.titles.push(alert.title.clone());
        }
        let score: u32 = incident.points.values().sum();
        if incident.reported || score < INCIDENT_SCORE {
            return None;
        }
        incident.reported = true;
        let mut why = vec![format!("score {score} (threshold {INCIDENT_SCORE})")];
        why.extend(incident.titles.iter().cloned());
        let root = self.tree.get(top)?;
        Some(Alert {
            kind: Kind::Incident,
            rule_id: "incident".into(),
            title: "Suspicious process tree".into(),
            level: Level::Critical,
            tags: Vec::new(),
            author: None,
            pid: Some(root.pid),
            image: root.image.clone(),
            command_line: root.command_line.clone(),
            tree: self.tree_name(top),
            process: self.tree_name(top),
            lineage: self.lineage(top),
            why,
            record: Vec::new(),
            quiet: false,
            ts: alert.ts,
        })
    }

    /// Names a process tree for as long as anyone keeps the alerts. Process
    /// IDs are reused, so the start time is part of it.
    fn tree_name(&self, root: ProcId) -> Option<String> {
        self.tree.get(root).map(story::key)
    }

    fn incident_root(&self, proc: ProcId) -> ProcId {
        let is_root = |p: &&Proc| {
            p.image.is_empty() || SYSTEM_ROOTS.contains(&p.image.to_lowercase().as_str())
        };
        let ancestors = self.tree.ancestors(proc);
        ancestors.iter().copied().take_while(|p| !is_root(p)).last().map_or(proc, |p| p.id)
    }

    fn prune(&mut self, now: u64) {
        self.tree.prune(now);
        self.tallies.prune(now);
        let tree = &self.tree;
        let known = |id: ProcId| tree.get(id).is_some();
        self.mass_rename.retain(known);
        self.repeats.retain(|(_, id, _), until| (*id == NO_PROCESS || known(*id)) && *until > now);
        self.incidents.retain(|id, _| known(*id));
        self.stories.retain(known);
    }
}

/// What matters about an event in which a process does something to another
/// program, or takes a library in.
fn essence(category: &str) -> &'static [&'static str] {
    match category {
        "image_load" => &["ImageLoaded"],
        "process_access" => &["TargetImage", "GrantedAccess"],
        "create_remote_thread" => &["TargetImage", "StartModule"],
        _ => &[],
    }
}

/// What a log record says, as `name = value`. Leaves out what differs between
/// two records of the same thing, such as times and session numbers.
fn record(event: &Event) -> Vec<String> {
    let telling = |name: &str| TELLING.iter().position(|t| *t == name).unwrap_or(TELLING.len());
    let mut names: Vec<&String> = event.fields.keys().collect();
    names.sort_by_key(|name| telling(name));
    let passing = |name: &str, value: &str| {
        ["LogonId", "IpPort", "ProcessId", "ThreadId", "HandleId"].iter().any(|end| name.ends_with(end))
            || is_guid(value)
            || value.parse::<jiff::Timestamp>().is_ok()
    };
    names
        .into_iter()
        .filter(|name| !BOILERPLATE.contains(&name.as_str()))
        .filter_map(|name| Some((name, event.text(name)?)))
        .filter(|(name, value)| !matches!(value.trim(), "" | "-") && !passing(name, value))
        .map(|(name, value)| format!("{name} = {value}"))
        .collect()
}

fn is_guid(text: &str) -> bool {
    let text = text.trim_matches(['{', '}']);
    text.len() == 36 && text.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
}

/// The alert's first ATT&CK technique without sub-technique, or its rule.
fn technique(alert: &Alert) -> String {
    alert
        .tags
        .iter()
        .filter_map(|t| t.strip_prefix("attack.t"))
        .find(|t| t.starts_with(|c: char| c.is_ascii_digit()))
        .map_or_else(|| alert.rule_id.clone(), |t| t.split('.').next().unwrap_or(t).to_string())
}
