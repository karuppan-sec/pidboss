//! The rules this server knows, and what was decided about them.

use crate::own::Own;
use crate::store::{hash, now, Store};
use anyhow::{Context, Result};
use edr::engine::{MASS_RENAME, MASS_RENAME_TITLE};
use edr::policy::{Bundle, Condition, Exception, Facts, Mode, Policy, Tuning, Verdict};
use edr::sigma::{self, KnownHarmless, Level, Rule, EXCEPTIONS_FILE};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
/// How far back the counts and suggestions look.
pub const WINDOW_MS: i64 = 30 * DAY_MS;
/// A rule on trial that stayed silent this long can go live.
const TRIAL_MS: i64 = 14 * DAY_MS;
const UNUSED_MS: i64 = 60 * DAY_MS;
const DISMISSED: i64 = 3;
const FLOOD: i64 = 20;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS rule_settings (
    rule TEXT PRIMARY KEY,
    mode TEXT,
    level TEXT,
    changed INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS exceptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule TEXT,
    machine INTEGER,
    conditions TEXT NOT NULL,
    reason TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER,
    hits INTEGER NOT NULL DEFAULT 0,
    last_hit INTEGER
);
CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,
    before TEXT NOT NULL,
    after TEXT NOT NULL,
    note TEXT NOT NULL
);
";

// --- the collection on disk

#[derive(Clone, Serialize)]
pub struct Entry {
    pub title: String,
    /// As the author set it.
    pub level: Level,
    pub default: Mode,
    pub source: String,
    pub category: String,
    pub tags: Vec<String>,
    /// Why it does not run unless someone switches it on.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why_off: String,
    #[serde(skip)]
    pub text: String,
    #[serde(skip)]
    pub essential: String,
}

#[derive(Clone, Default)]
pub struct Catalog {
    pub rules: BTreeMap<String, Arc<Entry>>,
    pub harmless: Vec<KnownHarmless>,
}

impl Catalog {
    /// Reads `rules`, which run by default, and `rules-trial`, which do not.
    pub fn load(folder: &Path) -> Result<Catalog> {
        let mut catalog = Catalog::default();
        let mut reasons = HashMap::new();
        let read = |name: &str| std::fs::read_to_string(folder.join(name)).unwrap_or_default();
        for line in read("rules-trial/community/reasons.tsv").lines() {
            reasons.extend(line.split_once('\t').map(|(id, why)| (id.to_string(), why.to_string())));
        }
        for line in read("rules/demoted.txt").lines() {
            let found = line.split_once('#').filter(|(id, _)| !id.trim().is_empty());
            reasons.extend(found.map(|(id, why)| (id.trim().to_string(), why.trim().to_string())));
        }
        for (name, default) in [("rules", Mode::On), ("rules-trial", Mode::Off)] {
            for file in sigma::rule_files(&folder.join(name))? {
                let text = std::fs::read_to_string(&file)?;
                if file.ends_with(EXCEPTIONS_FILE) {
                    catalog.harmless.extend(KnownHarmless::parse(&text)?);
                    continue;
                }
                let (rule, essential) = Rule::parse(&text)
                    .and_then(|rule| Ok((rule, sigma::essential(&text)?)))
                    .with_context(|| format!("reading {}", file.display()))?;
                let why_off = match default {
                    Mode::On => String::new(),
                    _ => reasons.remove(&rule.id).unwrap_or_else(|| why_off(&rule, &file)),
                };
                let entry = Entry {
                    title: rule.title,
                    level: rule.level,
                    default,
                    source: source(&file),
                    category: rule.category,
                    tags: rule.tags,
                    why_off,
                    text,
                    essential,
                };
                catalog.rules.insert(rule.id, Arc::new(entry));
            }
        }
        let built_in = Entry {
            title: MASS_RENAME_TITLE.into(),
            level: Level::Critical,
            default: Mode::On,
            source: "Ours".into(),
            category: "file_rename".into(),
            tags: vec!["attack.impact".into(), "attack.t1486".into()],
            why_off: String::new(),
            text: String::new(),
            essential: String::new(),
        };
        catalog.rules.insert(MASS_RENAME.into(), Arc::new(built_in));
        Ok(catalog)
    }

    /// The rules that machines should have, as they receive them.
    pub fn bundle(&self, settings: &Settings) -> Result<(String, String)> {
        let sent = |id: &String, entry: &Entry| {
            !entry.essential.is_empty() && settings.mode(id, entry.default) != Mode::Off
        };
        let rules: Vec<String> =
            self.rules.iter().filter(|(id, e)| sent(id, e)).map(|(_, e)| e.essential.clone()).collect();
        let known = |h: &&KnownHarmless| self.rules.get(&h.rule).is_some_and(|e| sent(&h.rule, e));
        let harmless: Vec<KnownHarmless> = self.harmless.iter().filter(known).cloned().collect();
        let mut bundle = Bundle { bundle: String::new(), rules, harmless };
        bundle.bundle = hash(&serde_json::to_string(&bundle)?)[..16].to_string();
        Ok((bundle.bundle.clone(), serde_json::to_string(&bundle)?))
    }

    /// This collection with the rules that people uploaded. One that this
    /// version cannot read any more is left out, and said so.
    pub fn with_own(&self, own: &[Own]) -> Catalog {
        let mut all = self.clone();
        for rule in own {
            match rule.entry() {
                Ok(entry) => {
                    // The collection may have gained the same rule since.
                    all.rules.entry(rule.rule.clone()).or_insert_with(|| Arc::new(entry));
                }
                Err(e) => eprintln!("warning: the uploaded rule {} cannot be used: {e:#}", rule.rule),
            }
        }
        all
    }

    pub fn title<'a>(&'a self, rule: &'a str) -> &'a str {
        self.rules.get(rule).map_or(rule, |e| &e.title)
    }
}

fn source(file: &Path) -> String {
    let parts: Vec<_> = file.iter().filter_map(|p| p.to_str()).collect();
    let community = parts.iter().position(|p| *p == "community").and_then(|i| parts.get(i + 1));
    match community {
        Some(&"splunk") => "Splunk".into(),
        Some(&"microsoft") => "Microsoft".into(),
        Some(name) => name.to_string(),
        None if parts.contains(&"core") => "Ours".into(),
        None => "SigmaHQ".into(),
    }
}

fn why_off(rule: &Rule, file: &Path) -> String {
    let why = if rule.level < Level::Medium {
        "low level: common in ordinary use"
    } else if rule.status == "experimental" {
        "marked experimental by its author"
    } else if file.iter().any(|p| p == "community") {
        "noisy, unproven or a duplicate in our tests"
    } else {
        "meant for hunting, or noisy in our tests"
    };
    why.into()
}

/// The parts of a rule that only people read.
pub fn describe(text: &str) -> Value {
    let raw: sigma_text::Raw = serde_yaml_ng::from_str(text).unwrap_or_default();
    json!(raw)
}

mod sigma_text {
    use serde::{Deserialize, Serialize};

    #[derive(Default, Deserialize, Serialize)]
    #[serde(default)]
    pub struct Raw {
        author: Option<String>,
        license: Option<String>,
        description: Option<String>,
        /// Some authors write one text here, others a list.
        references: Option<serde_yaml_ng::Value>,
        falsepositives: Option<serde_yaml_ng::Value>,
    }
}

// --- decisions

/// What was decided about one rule. Missing parts are as delivered.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    pub rule: String,
    pub mode: Option<Mode>,
    pub level: Option<Level>,
}

/// Every rule that is not as delivered, and since when.
#[derive(Default)]
pub struct Settings(HashMap<String, (Setting, i64)>);

impl Settings {
    pub fn mode(&self, rule: &str, default: Mode) -> Mode {
        self.0.get(rule).and_then(|(s, _)| s.mode).unwrap_or(default)
    }

    pub fn get(&self, rule: &str) -> Setting {
        let as_delivered = || Setting { rule: rule.into(), mode: None, level: None };
        self.0.get(rule).map_or_else(as_delivered, |(s, _)| s.clone())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Setting, i64)> {
        self.0.values().map(|(s, changed)| (s, *changed))
    }
}

/// An exception with everything the portal knows about it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Known {
    #[serde(flatten)]
    pub exception: Exception,
    /// Every machine, if missing.
    pub machine: Option<i64>,
    pub reason: String,
    pub created: i64,
    pub expires: Option<i64>,
    pub hits: i64,
    pub last_hit: Option<i64>,
}

impl Known {
    pub fn expired(&self) -> bool {
        self.expires.is_some_and(|e| e <= now())
    }

    fn applies(&self, machine: i64) -> bool {
        self.machine.is_none_or(|m| m == machine) && !self.expired()
    }
}

pub struct Change {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub before: Value,
    pub after: Value,
    pub note: String,
}

/// Alerts of one rule from one program, over the last weeks.
#[derive(Debug, Serialize)]
pub struct Group {
    pub rule: String,
    pub program: String,
    pub state: String,
    pub count: i64,
    pub last: i64,
    /// The newest alert of the group.
    pub alert: i64,
    pub note: String,
    #[serde(skip)]
    body: String,
}

impl Group {
    /// Whether one of these exceptions already hides alerts like the newest.
    pub fn covered(&self, exceptions: &[Known]) -> bool {
        let body: Value = serde_json::from_str(&self.body).unwrap_or_default();
        exceptions.iter().any(|k| !k.expired() && k.exception.covers(&Facts::from(&body)))
    }
}

/// Turns an enum into the text that stands for it in the database.
fn word<T: Serialize>(value: &T) -> Option<String> {
    serde_json::to_value(value).ok()?.as_str().map(String::from)
}

fn unword<T: serde::de::DeserializeOwned>(text: Option<String>) -> Option<T> {
    serde_json::from_value(text?.into()).ok()
}

fn put_exception(db: &Connection, k: &Known) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO exceptions (id, rule, machine, conditions, reason, created, expires, hits, last_hit)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            k.exception.id,
            k.exception.rule,
            k.machine,
            serde_json::to_string(&k.exception.when)?,
            k.reason,
            k.created,
            k.expires,
            k.hits,
            k.last_hit
        ],
    )?;
    Ok(())
}

pub fn put_setting(db: &Connection, s: &Setting) -> Result<()> {
    if s.mode.is_none() && s.level.is_none() {
        db.execute("DELETE FROM rule_settings WHERE rule = ?1", [&s.rule])?;
    } else {
        db.execute(
            "INSERT OR REPLACE INTO rule_settings VALUES (?1, ?2, ?3, ?4)",
            params![s.rule, s.mode.as_ref().and_then(word), s.level.as_ref().and_then(word), now()],
        )?;
    }
    Ok(())
}

pub fn log(db: &Connection, kind: &str, before: &impl Serialize, after: &impl Serialize, note: &str) -> Result<()> {
    db.execute(
        "INSERT INTO changes (ts, kind, before, after, note) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![now(), kind, serde_json::to_string(before)?, serde_json::to_string(after)?, note],
    )?;
    Ok(())
}

impl Store {
    pub fn settings(&self) -> Result<Settings> {
        let db = self.db();
        let mut query = db.prepare("SELECT rule, mode, level, changed FROM rule_settings")?;
        let rows = query.query_map([], |r| {
            let rule: String = r.get(0)?;
            let setting = Setting { rule: rule.clone(), mode: unword(r.get(1)?), level: unword(r.get(2)?) };
            Ok((rule, (setting, r.get(3)?)))
        })?;
        Ok(Settings(rows.collect::<rusqlite::Result<_>>()?))
    }

    /// Puts decisions about rules in force and notes them in the history.
    pub fn change_rules(&self, after: &[Setting], note: &str) -> Result<()> {
        let settings = self.settings()?;
        let before: Vec<Setting> = after.iter().map(|s| settings.get(&s.rule)).collect();
        if before == after {
            return Ok(());
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        after.iter().try_for_each(|s| put_setting(&tx, s))?;
        log(&tx, "rules", &before, &after, note)?;
        tx.commit()?;
        Ok(())
    }

    pub fn exceptions(&self) -> Result<Vec<Known>> {
        let db = self.db();
        let mut query = db.prepare(
            "SELECT id, rule, machine, conditions, reason, created, expires, hits, last_hit
             FROM exceptions ORDER BY id DESC",
        )?;
        let rows = query.query_map([], |r| {
            let when: Vec<Condition> = serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default();
            Ok(Known {
                exception: Exception { id: r.get(0)?, rule: r.get(1)?, when },
                machine: r.get(2)?,
                reason: r.get(4)?,
                created: r.get(5)?,
                expires: r.get(6)?,
                hits: r.get(7)?,
                last_hit: r.get(8)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn exception(&self, id: i64) -> Result<Option<Known>> {
        Ok(self.exceptions()?.into_iter().find(|k| k.exception.id == id))
    }

    /// Adds an exception, in place of an earlier one if given. If asked to,
    /// also closes the open alerts it covers. Returns its number and how many
    /// alerts were closed.
    pub fn add_exception(&self, mut known: Known, instead: Option<Known>, close: bool) -> Result<(i64, usize)> {
        let covered = if close { self.covered(&known)? } else { Vec::new() };
        let mut db = self.db();
        let tx = db.transaction()?;
        // Numbers are never used twice: sensors count matches by them.
        let last: Option<i64> =
            tx.query_row("SELECT seq FROM sqlite_sequence WHERE name = 'exceptions'", [], |r| r.get(0)).optional()?;
        known.exception.id = last.unwrap_or(0) + 1;
        if let Some(old) = &instead {
            tx.execute("DELETE FROM exceptions WHERE id = ?1", [old.exception.id])?;
        }
        put_exception(&tx, &known)?;
        log(&tx, "exception", &instead, &known, &known.reason)?;
        let mut closed = 0;
        for (id, _) in covered.iter().filter(|(_, body)| body["state"] == "open") {
            closed += tx.execute(
                "UPDATE alerts SET state = 'false_alarm', note = ?2, changed = ?3 WHERE id = ?1 AND state = 'open'",
                params![id, format!("Exception: {}", known.reason), now()],
            )?;
        }
        tx.commit()?;
        Ok((known.exception.id, closed))
    }

    pub fn remove_exception(&self, id: i64, note: &str) -> Result<bool> {
        let Some(known) = self.exception(id)? else { return Ok(false) };
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute("DELETE FROM exceptions WHERE id = ?1", [id])?;
        log(&tx, "exception", &known, &Value::Null, note)?;
        tx.commit()?;
        Ok(true)
    }

    /// Stored alerts that an exception would have hidden, newest first.
    pub fn covered(&self, known: &Known) -> Result<Vec<(i64, Value)>> {
        let db = self.db();
        let mut query = db.prepare(
            "SELECT id, state, ts, body FROM alerts
             WHERE kind != 'incident' AND state != 'quiet'
               AND (?1 IS NULL OR rule = ?1) AND (?2 IS NULL OR machine = ?2)
             ORDER BY id DESC LIMIT 20000",
        )?;
        let rows = query.query_map(params![known.exception.rule, known.machine], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, String>(3)?))
        })?;
        let mut found = Vec::new();
        for row in rows {
            let (id, state, ts, body) = row?;
            let body: Value = serde_json::from_str(&body).unwrap_or_default();
            if known.exception.covers(&Facts::from(&body)) {
                let command = body["command_line"].clone();
                let summary = json!({
                    "id": id, "state": state, "ts": ts, "title": body["title"], "level": body["level"],
                    "image": body["image"], "command_line": command, "record": body["record"],
                });
                found.push((id, summary));
            }
        }
        Ok(found)
    }

    pub fn changes(&self, before: Option<i64>) -> Result<Vec<Change>> {
        let db = self.db();
        let mut query = db.prepare(
            "SELECT id, ts, kind, before, after, note FROM changes
             WHERE ?1 IS NULL OR id < ?1 ORDER BY id DESC LIMIT 200",
        )?;
        let parsed = |text: String| serde_json::from_str(&text).unwrap_or(Value::Null);
        let rows = query.query_map([before], |r| {
            Ok(Change {
                id: r.get(0)?,
                ts: r.get(1)?,
                kind: r.get(2)?,
                before: parsed(r.get(3)?),
                after: parsed(r.get(4)?),
                note: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Puts things back as they were before a change. That is a change too.
    pub fn undo(&self, id: i64) -> Result<bool> {
        let Some(change) = self.changes(Some(id + 1))?.into_iter().find(|c| c.id == id) else {
            return Ok(false);
        };
        let note = format!("Undid change {id}");
        if change.kind == "rules" {
            let before: Vec<Setting> = serde_json::from_value(change.before)?;
            self.change_rules(&before, &note)?;
            return Ok(true);
        }
        if change.kind == "own" {
            let before: Vec<Own> = serde_json::from_value(change.before)?;
            let after: Vec<Own> = serde_json::from_value(change.after)?;
            let possible = self.own_unchanged(&before, &after)?;
            if possible {
                self.change_own(&after, &before, &note)?;
            }
            return Ok(possible);
        }
        let before: Option<Known> = serde_json::from_value(change.before)?;
        let after: Option<Known> = serde_json::from_value(change.after)?;
        let exists = |k: &Known| Ok::<_, anyhow::Error>(self.exception(k.exception.id)?.is_some());
        // Only if things still are as this change left them.
        if before.as_ref().map_or(Ok(false), exists)? || !after.as_ref().map_or(Ok(true), exists)? {
            return Ok(false);
        }
        let mut db = self.db();
        let tx = db.transaction()?;
        if let Some(added) = &after {
            tx.execute("DELETE FROM exceptions WHERE id = ?1", [added.exception.id])?;
        }
        if let Some(removed) = &before {
            put_exception(&tx, removed)?;
        }
        log(&tx, "exception", &after, &before, &note)?;
        tx.commit()?;
        Ok(true)
    }

    /// Alerts since a moment, by rule, program and state.
    pub fn groups(&self, since: i64) -> Result<Vec<Group>> {
        let db = self.db();
        let mut query = db.prepare(
            "SELECT g.rule, g.program, g.state, g.count, g.last, g.newest, a.note, a.body
             FROM (SELECT rule, program, state, count(*) AS count, max(ts) AS last, max(id) AS newest
                   FROM alerts WHERE ts > ?1 AND kind != 'incident' GROUP BY rule, program, state) g
             JOIN alerts a ON a.id = g.newest ORDER BY g.last DESC",
        )?;
        let rows = query.query_map([since], |r| {
            Ok(Group {
                rule: r.get(0)?,
                program: r.get(1)?,
                state: r.get(2)?,
                count: r.get(3)?,
                last: r.get(4)?,
                alert: r.get(5)?,
                note: r.get(6)?,
                body: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// What one machine should do beyond running the rules it was sent.
    pub fn tuning(&self, catalog: &Catalog, settings: &Settings, machine: i64) -> Result<Tuning> {
        let mut tuning = Tuning::default();
        for (setting, _) in settings.iter() {
            let Some(entry) = catalog.rules.get(&setting.rule) else { continue };
            match settings.mode(&setting.rule, entry.default) {
                Mode::Quiet => drop(tuning.quiet.insert(setting.rule.clone())),
                // Sensors that keep their own rules still send these.
                Mode::Off => drop(tuning.off.insert(setting.rule.clone())),
                Mode::On => {}
            }
            if let Some(level) = setting.level {
                tuning.levels.insert(setting.rule.clone(), level);
            }
        }
        let known = self.exceptions()?.into_iter().filter(|k| k.applies(machine));
        tuning.exceptions = known.map(|k| k.exception).collect();
        Ok(tuning)
    }

    /// Notes how often a sensor used its exceptions since its last report. It
    /// counts from its start, so a smaller number means that it started anew.
    pub fn count_exceptions(db: &Connection, old: &Value, new: &Value) -> rusqlite::Result<()> {
        let same_run = old["started"] == new["started"];
        for (id, count) in new["excepted"].as_object().into_iter().flatten() {
            let earlier = if same_run { old["excepted"][id].as_i64().unwrap_or(0) } else { 0 };
            let more = count.as_i64().unwrap_or(0) - earlier;
            if let (Ok(id), true) = (id.parse::<i64>(), more > 0) {
                let sql = "UPDATE exceptions SET hits = hits + ?2, last_hit = ?3 WHERE id = ?1";
                db.execute(sql, params![id, more, now()])?;
            }
        }
        Ok(())
    }
}

/// Everything a machine should do, under a name that changes with it.
pub fn policy(bundle: &str, tuning: Tuning) -> Result<Policy> {
    let version = hash(&format!("{bundle} {}", serde_json::to_string(&tuning)?))[..16].to_string();
    Ok(Policy { version, bundle: bundle.into(), tuning })
}

/// Applies decisions to an alert that a sensor sent before it knew of them, or
/// that comes from a sensor that knows nothing of them. Returns the state to
/// store it under, and the exception that covers it.
pub fn judge(tuning: &Tuning, alert: &mut Value) -> (&'static str, Option<i64>) {
    if alert["kind"] == "incident" {
        return ("open", None);
    }
    let rule = alert["rule_id"].as_str().unwrap_or("").to_string();
    if let Some(level) = tuning.levels.get(&rule) {
        alert["level"] = json!(level);
    }
    let quiet = alert["quiet"] == true;
    match tuning.verdict(&Facts::from(&*alert)) {
        Verdict::Excepted(id) => ("false_alarm", Some(id)),
        Verdict::Record | Verdict::Drop => ("quiet", None),
        Verdict::Alert if quiet => ("quiet", None),
        Verdict::Alert => ("open", None),
    }
}

// --- suggestions

/// Things about the rules that deserve a decision.
pub fn suggestions(catalog: &Catalog, store: &Store) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    let settings = store.settings()?;
    let exceptions = store.exceptions()?;
    let groups = store.groups(now() - WINDOW_MS)?;
    let count = |rule: &str, program: Option<&str>, state: &str| -> i64 {
        let same = |g: &&Group| g.rule == rule && g.state == state && program.is_none_or(|p| p == g.program);
        groups.iter().filter(same).map(|g| g.count).sum()
    };
    for g in &groups {
        let (rule, program) = (g.rule.as_str(), Some(g.program.as_str()));
        let dismissed = g.state == "false_alarm" && g.count >= DISMISSED;
        if dismissed && count(rule, None, "resolved") == 0 && !g.covered(&exceptions) {
            out.push(json!({
                "kind": "dismissed", "rule": rule, "title": catalog.title(rule), "program": g.program,
                "count": g.count, "alert": g.alert,
            }));
        }
        if g.state == "open" && g.count >= FLOOD {
            out.push(json!({
                "kind": "flood", "rule": rule, "title": catalog.title(rule), "program": g.program,
                "count": g.count, "alert": g.alert, "dismissed": count(rule, program, "false_alarm"),
            }));
        }
    }
    let machines = store.machines()?;
    let sees = |id: &str, category: &str| {
        machines.iter().any(|m| {
            let lists = |list: &str, name: &str| m.status[list].as_array().map(|l| l.iter().any(|c| c == name));
            // Older sensors do not say which rules lack a detail.
            lists("blind", category) == Some(false) && lists("starved", id) != Some(true)
        })
    };
    let ready: Vec<&String> = settings
        .iter()
        .filter(|(s, changed)| s.mode == Some(Mode::Quiet) && *changed < now() - TRIAL_MS)
        .filter(|(s, _)| catalog.rules.get(&s.rule).is_some_and(|e| sees(&s.rule, &e.category)))
        .filter(|(s, _)| count(&s.rule, None, "quiet") == 0)
        .map(|(s, _)| &s.rule)
        .collect();
    if !ready.is_empty() {
        out.push(json!({ "kind": "ready", "rules": ready, "days": TRIAL_MS / DAY_MS }));
    }
    for k in &exceptions {
        if k.last_hit.unwrap_or(k.created) < now() - UNUSED_MS {
            let rule = k.exception.rule.as_deref().map(|r| catalog.title(r));
            out.push(json!({
                "kind": "unused", "exception": k.exception.id, "title": rule, "reason": k.reason,
                "days": UNUSED_MS / DAY_MS,
            }));
        }
    }
    for m in &machines {
        if m.status["rejected"].as_i64().unwrap_or(0) > 0 {
            out.push(json!({ "kind": "rejected", "machine": m.name, "count": m.status["rejected"] }));
        }
        if m.status["rules"].is_number() && !m.status["policy"].is_string() {
            out.push(json!({ "kind": "old_sensor", "machine": m.name }));
        }
    }
    Ok(out)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// One rule that runs by default and one that does not.
    pub fn small_catalog() -> Catalog {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let n = COUNT.fetch_add(1, Ordering::Relaxed);
        let folder = std::env::temp_dir().join(format!("edr-rules-{}-{n}", std::process::id()));
        for (name, id) in [("rules", "live"), ("rules-trial", "trial")] {
            std::fs::create_dir_all(folder.join(name)).unwrap();
            let text = format!(
                "title: The {id} rule\nid: {id}\nlevel: medium\nauthor: Someone\ndescription: Words\n\
                 logsource: {{category: process_creation}}\ndetection: {{s: {{Image: x}}, condition: s}}\n"
            );
            std::fs::write(folder.join(name).join("a.yml"), text).unwrap();
        }
        let harmless = "- {rule: live, reason: known, when: {CommandLine: y}}\n";
        std::fs::write(folder.join("rules").join(EXCEPTIONS_FILE), harmless).unwrap();
        let catalog = Catalog::load(&folder).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        catalog
    }

    fn set(rule: &str, mode: Option<Mode>, level: Option<Level>) -> Setting {
        Setting { rule: rule.into(), mode, level }
    }

    fn sent(catalog: &Catalog, store: &Store) -> Vec<String> {
        let (_, content) = catalog.bundle(&store.settings().unwrap()).unwrap();
        let bundle: Bundle = serde_json::from_str(&content).unwrap();
        let (rules, rejected) = bundle.compile();
        assert!(rejected.is_empty(), "{rejected:?}");
        rules.rules().iter().map(|r| r.id.clone()).collect()
    }

    #[test]
    fn whole_collection_reaches_machines_intact() {
        let catalog = Catalog::load(Path::new("..")).unwrap();
        let store = Store::in_memory();
        let ids = sent(&catalog, &store);
        let active = catalog.rules.values().filter(|e| e.default == Mode::On).count();
        assert!(ids.len() > 2_900 && ids.len() == active - 1, "all but the built-in one");
        let explained = |e: &Arc<Entry>| e.default == Mode::On || !e.why_off.is_empty();
        assert!(catalog.rules.values().all(explained));
        for (id, rule) in &catalog.rules {
            let about = describe(&rule.text);
            let author = about["author"].is_string();
            assert!(author || rule.source == "Ours", "{id}");
        }
    }

    #[test]
    fn decisions_change_what_machines_run_and_can_be_undone() {
        let (catalog, store) = (small_catalog(), Store::in_memory());
        assert_eq!(sent(&catalog, &store), ["live"]);
        let decide = |s: Setting| store.change_rules(&[s], "because").unwrap();
        decide(set("live", Some(Mode::Off), None));
        assert!(sent(&catalog, &store).is_empty());
        decide(set("trial", Some(Mode::Quiet), Some(Level::High)));
        assert_eq!(sent(&catalog, &store), ["trial"]);
        let tuning = store.tuning(&catalog, &store.settings().unwrap(), 1).unwrap();
        assert!(tuning.quiet.contains("trial") && tuning.off.contains("live"));
        assert_eq!(tuning.levels["trial"], Level::High);

        decide(set("trial", Some(Mode::Quiet), Some(Level::High)));
        let changes = store.changes(None).unwrap();
        assert_eq!(changes.len(), 2, "no change, no entry");
        assert!(store.undo(changes[1].id).unwrap());
        assert_eq!(sent(&catalog, &store), ["live", "trial"]);
        assert_eq!(store.changes(None).unwrap()[0].note, "Undid change 1");
        assert!(!store.undo(99).unwrap());
    }

    fn exception(rule: &str, command: &str, machine: Option<i64>, expires: Option<i64>) -> Known {
        let when = json!([{"field": "command", "how": "contains", "value": command}]);
        let when = serde_json::from_value(when).unwrap();
        let exception = Exception { id: 0, rule: Some(rule.into()), when };
        Known { exception, machine, reason: "my backup".into(), created: now(), expires, hits: 0, last_hit: None }
    }

    #[test]
    fn exceptions_close_alerts_expire_and_come_back() {
        let (catalog, store) = (small_catalog(), Store::in_memory());
        let machine = || {
            let key = store.enroll(&store.new_enrollment().unwrap(), "pc").unwrap().unwrap();
            store.machine_by_key(&key).unwrap().unwrap()
        };
        let (one, two) = (machine(), machine());
        let tuning = |m| store.tuning(&catalog, &store.settings().unwrap(), m).unwrap();
        let alert = |command: &str| json!({"kind": "rule", "rule_id": "live", "level": "medium", "command_line": command});
        let send = |m, batch: &str, status: Value| {
            let mut alerts = [alert("backup now"), alert("evil")];
            store.report(m, batch, &mut alerts, &status, &tuning(m)).unwrap();
        };
        let states = || -> Vec<String> {
            let mut all: Vec<_> = store.alerts(&Default::default()).unwrap().into_iter().map(|a| a.state).collect();
            all.sort();
            all
        };
        send(one, "a", json!({}));
        let (id, closed) = store.add_exception(exception("live", "BACKUP", Some(one), None), None, true).unwrap();
        assert_eq!((closed, states()), (1, vec!["false_alarm".to_string(), "open".into()]));

        // An old sensor sends it anyway, and another machine is not covered.
        send(one, "b", json!({}));
        send(two, "b", json!({}));
        assert_eq!(states().iter().filter(|s| *s == "false_alarm").count(), 2);
        // A new sensor counts by itself, from its own start.
        for (started, count) in [(1, 5), (1, 7), (2, 1)] {
            let status = json!({"started": started, "excepted": {id.to_string(): count}});
            store.report(one, "", &mut [], &status, &tuning(one)).unwrap();
        }
        assert_eq!(store.exceptions().unwrap()[0].hits, 1 + 7 + 1);

        store.add_exception(exception("live", "old", None, Some(now() - 1)), None, false).unwrap();
        assert_eq!((tuning(one).exceptions.len(), tuning(two).exceptions.len()), (1, 0), "one has expired");

        assert!(store.remove_exception(id, "").unwrap());
        assert!(tuning(one).exceptions.is_empty());
        let removal = store.changes(None).unwrap()[0].id;
        assert!(store.undo(removal).unwrap());
        assert_eq!(tuning(one).exceptions[0].id, id);
        assert!(!store.undo(removal).unwrap(), "it is back already");
        let (next, _) = store.add_exception(exception("live", "x", None, None), None, false).unwrap();
        assert!(next > id + 1, "numbers are never used twice");

        let old = store.exception(id).unwrap();
        let (new, _) = store.add_exception(exception("live", "wider", None, None), old, false).unwrap();
        let ids = || -> Vec<i64> { tuning(one).exceptions.iter().map(|e| e.id).collect() };
        assert_eq!(ids(), [new, next], "one takes the place of the other");
        assert!(store.undo(store.changes(None).unwrap()[0].id).unwrap());
        assert_eq!(ids(), [next, id]);
    }

    #[test]
    fn rules_on_trial_record_a_limited_number_of_matches() {
        let (catalog, store) = (small_catalog(), Store::in_memory());
        let key = store.enroll(&store.new_enrollment().unwrap(), "pc").unwrap().unwrap();
        let machine = store.machine_by_key(&key).unwrap().unwrap();
        store.change_rules(&[set("trial", Some(Mode::Quiet), None)], "").unwrap();
        let tuning = store.tuning(&catalog, &store.settings().unwrap(), machine).unwrap();
        let alert = json!({"kind": "rule", "rule_id": "trial", "level": "high", "quiet": true});
        for batch in 0..3 {
            let mut alerts = vec![alert.clone(); 100];
            store.report(machine, &batch.to_string(), &mut alerts, &json!({}), &tuning).unwrap();
        }
        assert_eq!(store.groups(-1).unwrap()[0].count, 200);
        assert_eq!(store.open_counts().unwrap(), ([0; 5], 0));
        assert!(store.alerts(&Default::default()).unwrap().is_empty(), "nobody has to look at them");
    }

    #[test]
    fn repeated_false_alarms_lead_to_a_suggestion() {
        let (catalog, store) = (small_catalog(), Store::in_memory());
        let key = store.enroll(&store.new_enrollment().unwrap(), "pc").unwrap().unwrap();
        let machine = store.machine_by_key(&key).unwrap().unwrap();
        let alert = json!({"kind": "rule", "rule_id": "live", "level": "medium", "image": "C:\\a.exe", "ts": now()});
        let status = json!({"rules": 5, "policy": "x", "rejected": 0, "blind": []});
        store.report(machine, "a", &mut vec![alert; 25], &status, &Tuning::default()).unwrap();
        let kinds = || -> Vec<Value> {
            suggestions(&catalog, &store).unwrap().into_iter().map(|s| s["kind"].clone()).collect()
        };
        assert_eq!(kinds(), ["flood"]);
        let first = store.alerts(&Default::default()).unwrap()[0].id;
        assert_eq!(store.similar(first).unwrap(), 24);
        assert_eq!(store.update_similar(first, crate::store::State::FalseAlarm, "mine").unwrap(), 25);
        assert_eq!(kinds(), ["dismissed"]);
        let when = json!([{"field": "program", "how": "ends", "value": "a.exe"}]);
        let mut known = exception("live", "", None, None);
        known.exception.when = serde_json::from_value(when).unwrap();
        let (id, _) = store.add_exception(known, None, false).unwrap();
        assert!(kinds().is_empty(), "an exception takes care of it");
        store.remove_exception(id, "").unwrap();
        store.report(machine, "b", &mut [], &json!({"rules": 5}), &Tuning::default()).unwrap();
        assert_eq!(kinds(), ["dismissed", "old_sensor"]);
    }

    #[test]
    fn a_silent_trial_counts_only_where_the_rule_could_fire() {
        let (catalog, store) = (small_catalog(), Store::in_memory());
        let key = store.enroll(&store.new_enrollment().unwrap(), "pc").unwrap().unwrap();
        let machine = store.machine_by_key(&key).unwrap().unwrap();
        let category = &catalog.rules["trial"].category;
        store.change_rules(&[set("trial", Some(Mode::Quiet), None)], "").unwrap();
        store.db().execute("UPDATE rule_settings SET changed = 0", []).unwrap();
        let ready = |status: Value| {
            let status = json!({"rules": 5, "policy": "x", "rejected": 0, "blind": status["blind"], "starved": status["starved"]});
            store.report(machine, &status.to_string(), &mut [], &status, &Tuning::default()).unwrap();
            suggestions(&catalog, &store).unwrap().iter().any(|s| s["kind"] == "ready")
        };
        assert!(ready(json!({"blind": []})), "an older sensor");
        assert!(ready(json!({"blind": [], "starved": ["other"]})));
        assert!(!ready(json!({"blind": [category], "starved": []})), "no such events there");
        assert!(!ready(json!({"blind": [], "starved": ["trial"]})), "they lack what the rule asks for");
    }
}
