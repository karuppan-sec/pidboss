//! Helps people write a rule of their own: turns the choices of a form into
//! Sigma text and back, and tries the rule on examples before it runs anywhere.

use crate::attack;
use crate::own;
use crate::rules::Catalog;
use crate::store::Store;
use crate::trial;
use crate::web::{ok, refuse, Answer, App, Shared};
use anyhow::{ensure, Result};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use edr::event::{Event, Gaps};
use edr::orders::HELP;
use edr::policy::Mode;
use edr::sigma::{Level, Rule, View};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use serde_yaml_ng::{Mapping, Value as Yaml};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const MAX_ROWS: usize = 40;
const MAX_VALUES: usize = 200;
const MAX_VALUE: usize = 1_000;
const MAX_SAMPLES: usize = 20;
/// Hits that are shown. All are counted.
const SHOWN: usize = 12;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/maker/try", post(attempt))
        .route("/api/maker/{id}", get(open))
        .route("/api/commands", get(|| async { ok(json!({ "help": HELP })) }))
}

// --- the form

/// How a part of an event is compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum How {
    Is,
    Contains,
    Starts,
    Ends,
    /// Contains every one of the values, not just one.
    Every,
    /// The whole text, where `*` stands for anything.
    Pattern,
}

impl How {
    const ALL: [How; 6] = [How::Is, How::Contains, How::Starts, How::Ends, How::Every, How::Pattern];

    fn suffix(self) -> &'static str {
        match self {
            How::Is | How::Pattern => "",
            How::Contains => "|contains",
            How::Starts => "|startswith",
            How::Ends => "|endswith",
            How::Every => "|contains|all",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub field: String,
    pub how: How,
    /// One of them is enough, except for [`How::Every`].
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Join {
    #[default]
    All,
    Any,
}

type Sample = BTreeMap<String, Value>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Draft {
    /// Stays the same when the rule is changed later.
    #[serde(default)]
    pub id: Option<String>,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub level: Level,
    #[serde(default)]
    pub techniques: Vec<String>,
    #[serde(default)]
    pub harmless: Vec<String>,
    /// As Sigma names it, or `service:<log>`.
    pub category: String,
    #[serde(default)]
    pub join: Join,
    pub rows: Vec<Row>,
    /// Any of these, and the rule stays silent.
    #[serde(default)]
    pub unless: Vec<Row>,
    /// Examples that the rule must catch, and that it must not.
    #[serde(default)]
    pub catch: Vec<Sample>,
    #[serde(default)]
    pub pass: Vec<Sample>,
    /// What the rule says besides, such as who wrote it. The form does not show
    /// it, but it must not get lost: licences ask for the author's name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rest: BTreeMap<String, Value>,
}

/// Keys of a rule that the form writes by itself.
const SHOWN_KEYS: [&str; 10] =
    ["title", "id", "status", "description", "tags", "logsource", "detection", "falsepositives", "level", "tests"];

/// Text as Sigma writes it. `*` and `?` mean themselves, or are wildcards.
///
/// In Sigma, `C:\Users\*\x.exe` asks for a real star, because the backslash
/// before it takes its meaning away. Nobody expects that, so the form does it.
fn written(text: &str, wild: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text.chars().peekable();
    while let Some(c) = rest.next() {
        let escape = match c {
            '*' | '?' => !wild,
            // Before anything else, a backslash stands for itself.
            '\\' => matches!(rest.peek(), Some('*' | '?' | '\\')),
            _ => false,
        };
        if escape {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The reverse of [`written`], and whether there are wildcards. `None` if the
/// text has both wildcards and real stars, which the form cannot tell apart.
fn meant(text: &str) -> Option<(String, bool)> {
    let mut out = String::with_capacity(text.len());
    let (mut wild, mut real) = (false, false);
    let mut rest = text.chars().peekable();
    while let Some(c) = rest.next() {
        let c = match c {
            '\\' => rest.next_if(|n| matches!(n, '*' | '?' | '\\')).inspect(|n| real |= *n != '\\').unwrap_or('\\'),
            c => {
                wild |= matches!(c, '*' | '?');
                c
            }
        };
        out.push(c);
    }
    (!(wild && real)).then_some((out, wild))
}

impl Row {
    fn key(&self) -> String {
        format!("{}{}", self.field, self.how.suffix())
    }

    /// Without the empty lines that a form leaves behind.
    fn used(&self) -> impl Iterator<Item = &String> {
        self.values.iter().filter(|v| !v.trim().is_empty())
    }

    fn is_empty(&self) -> bool {
        self.used().next().is_none()
    }

    fn check(&self) -> Result<()> {
        ensure!(self.values.len() <= MAX_VALUES, "At most {MAX_VALUES} texts fit in one condition.");
        ensure!(self.values.iter().all(|v| v.len() <= MAX_VALUE), "A text is longer than {MAX_VALUE} letters.");
        let known = !self.field.is_empty() && self.field.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        ensure!(known, "A condition names no part of the event.");
        Ok(())
    }

    fn entry(&self) -> (Yaml, Yaml) {
        let write = |v: &String| Yaml::String(written(v, self.how == How::Pattern));
        let mut values: Vec<Yaml> = self.used().map(write).collect();
        let value = if values.len() == 1 { values.remove(0) } else { Yaml::Sequence(values) };
        (Yaml::String(self.key()), value)
    }

    fn read(key: &Yaml, value: &Yaml) -> Option<Row> {
        let key = key.as_str()?;
        let (field, suffix) = key.split_at(key.find('|').unwrap_or(key.len()));
        let mut how = How::ALL.into_iter().find(|h| h.suffix() == suffix)?;
        // The form has a line for each text, so a line break would make two.
        let text = |v: &Yaml| v.as_str().filter(|t| !t.contains(['\n', '\r'])).map(String::from);
        let texts: Vec<String> = match value {
            Yaml::Sequence(items) => items.iter().map(text).collect::<Option<_>>()?,
            one => vec![text(one)?],
        };
        let read: Vec<(String, bool)> = texts.iter().map(|t| meant(t)).collect::<Option<_>>()?;
        if read.iter().any(|(_, wild)| *wild) {
            // Among wildcards, a real star next to one would become one.
            let stars = read.iter().any(|(text, wild)| !wild && text.contains(['*', '?']));
            if how != How::Is || stars {
                return None;
            }
            how = How::Pattern;
        }
        Some(Row { field: field.into(), how, values: read.into_iter().map(|(text, _)| text).collect() })
    }
}

impl Draft {
    /// The part of the rule that decides. Conditions about the same field in
    /// the same way cannot share one block, so they get blocks of their own.
    fn detection(&self) -> Result<Mapping> {
        let (rows, unless): (Vec<&Row>, Vec<&Row>) =
            (self.rows.iter().filter(|r| !r.is_empty()).collect(), self.unless.iter().filter(|r| !r.is_empty()).collect());
        ensure!(!rows.is_empty(), "Say first what must be true.");
        ensure!(rows.len() + unless.len() <= MAX_ROWS, "At most {MAX_ROWS} conditions fit in one rule.");
        rows.iter().chain(&unless).try_for_each(|r| r.check())?;
        let mut blocks: Vec<Mapping> = Vec::new();
        for row in rows {
            let (key, value) = row.entry();
            let free = blocks.iter_mut().find(|b| self.join == Join::All && !b.contains_key(&key));
            match free {
                Some(block) => {
                    block.insert(key, value);
                }
                None => blocks.push(Mapping::from_iter([(key, value)])),
            }
        }
        let mut out = Mapping::new();
        let several = blocks.len() > 1;
        for (i, block) in blocks.into_iter().enumerate() {
            let name = if several { format!("selection_{}", i + 1) } else { "selection".into() };
            out.insert(name.into(), Yaml::Mapping(block));
        }
        let mut condition = match (several, self.join) {
            (false, _) => "selection",
            (true, Join::All) => "all of selection_*",
            (true, Join::Any) => "1 of selection_*",
        }
        .to_string();
        for (i, row) in unless.iter().enumerate() {
            out.insert(format!("filter_{}", i + 1).into(), Yaml::Mapping(Mapping::from_iter([row.entry()])));
        }
        if !unless.is_empty() {
            condition.push_str(" and not 1 of filter_*");
        }
        out.insert("condition".into(), condition.into());
        Ok(out)
    }

    fn log_source(&self) -> Mapping {
        let mut source = Mapping::from_iter([("product".into(), "windows".into())]);
        match self.category.strip_prefix("service:") {
            Some(service) => source.insert("service".into(), service.into()),
            None => source.insert("category".into(), self.category.as_str().into()),
        };
        source
    }

    fn write(&self) -> Result<String> {
        let samples = |list: &[Sample]| -> Vec<Sample> { list.iter().filter(|s| !s.is_empty()).cloned().collect() };
        let title = self.title.trim();
        ensure!(self.catch.len() + self.pass.len() <= MAX_SAMPLES, "At most {MAX_SAMPLES} examples fit in one rule.");
        let mut rule = Mapping::new();
        let mut put = |name: &str, value: Yaml| rule.insert(name.into(), value);
        put("title", if title.is_empty() { "A rule without a name" } else { title }.into());
        if let Some(id) = &self.id {
            put("id", id.as_str().into());
        }
        let rest = |name: &str| self.rest.get(name).map(serde_yaml_ng::to_value).transpose();
        put("status", rest("status")?.unwrap_or("experimental".into()));
        if !self.description.trim().is_empty() {
            put("description", self.description.trim().into());
        }
        for name in self.rest.keys().filter(|k| !SHOWN_KEYS.contains(&k.as_str())) {
            put(name, rest(name)?.unwrap_or_default());
        }
        let mut tags: Vec<Yaml> = self.techniques.iter().map(|t| format!("attack.{}", t.to_lowercase()).into()).collect();
        if let Some(Yaml::Sequence(others)) = rest("tags")? {
            tags.extend(others);
        }
        if !tags.is_empty() {
            put("tags", Yaml::Sequence(tags));
        }
        put("logsource", Yaml::Mapping(self.log_source()));
        put("detection", Yaml::Mapping(self.detection()?));
        let harmless: Vec<Yaml> =
            self.harmless.iter().map(|h| h.trim()).filter(|h| !h.is_empty()).map(Yaml::from).collect();
        if !harmless.is_empty() {
            put("falsepositives", Yaml::Sequence(harmless));
        }
        put("level", serde_yaml_ng::to_value(self.level)?);
        let mut tests = Mapping::new();
        for (name, list) in [("match", samples(&self.catch)), ("ignore", samples(&self.pass))] {
            if !list.is_empty() {
                tests.insert(name.into(), serde_yaml_ng::to_value(list)?);
            }
        }
        if !tests.is_empty() {
            put("tests", Yaml::Mapping(tests));
        }
        Ok(serde_yaml_ng::to_string(&rule)?)
    }

    /// The form behind a rule, if the form can say all that the rule does.
    fn read(text: &str) -> Option<Draft> {
        let raw: Mapping = serde_yaml_ng::from_str(text).ok()?;
        let known = Rule::parse(text).ok()?;
        // Numbers count as texts, as they do for the engine.
        let detection = &plain(raw.get("detection")?.as_mapping()?);
        let condition = detection.get("condition")?.as_str()?;
        let (mut rows, mut unless) = (Vec::new(), Vec::new());
        for (name, block) in detection {
            let name = name.as_str()?;
            if name == "condition" {
                continue;
            }
            let into = if name.starts_with("filter") { &mut unless } else { &mut rows };
            for (key, value) in block.as_mapping()? {
                into.push(Row::read(key, value)?);
            }
        }
        let list = |value: Option<&Yaml>| -> Vec<String> {
            match value {
                Some(Yaml::Sequence(items)) => items.iter().filter_map(|i| i.as_str().map(String::from)).collect(),
                Some(Yaml::String(one)) => vec![one.clone()],
                _ => Vec::new(),
            }
        };
        let samples = |name: &str| -> Vec<Sample> {
            let list = raw.get("tests").and_then(|t| t.get(name)).cloned();
            list.and_then(|l| serde_yaml_ng::from_value(l).ok()).unwrap_or_default()
        };
        let (catch, pass) = (samples("match"), samples("ignore"));
        if catch.len() + pass.len() > MAX_SAMPLES {
            return None;
        }
        let as_json = |v: &Yaml| serde_json::to_value(v).ok();
        let mut rest = BTreeMap::new();
        for (key, value) in &raw {
            let key = key.as_str()?;
            if !SHOWN_KEYS.contains(&key) || (key == "status" && value != "experimental") {
                rest.insert(key.to_string(), as_json(value)?);
            }
        }
        let others: Vec<&String> = known.tags.iter().filter(|t| attack::named(std::slice::from_ref(*t)).is_empty()).collect();
        if !others.is_empty() {
            rest.insert("tags".into(), json!(others));
        }
        let draft = Draft {
            id: Some(known.id),
            title: known.title,
            description: raw.get("description").and_then(Yaml::as_str).unwrap_or_default().trim().into(),
            level: known.level,
            techniques: attack::named(&known.tags),
            harmless: list(raw.get("falsepositives")),
            category: known.category,
            join: if condition.starts_with("1 of") { Join::Any } else { Join::All },
            rows,
            unless,
            catch,
            pass,
            rest,
        };
        // Whatever the form would lose or change shows here.
        let mut source = raw.get("logsource")?.as_mapping()?.clone();
        source.entry("product".into()).or_insert("windows".into());
        (draft.detection().ok()? == *detection && draft.log_source() == source).then_some(draft)
    }

    /// Whether each condition holds for an example, in the order of the form.
    /// Tells people which one is in the way.
    fn verdicts(&self, rows: &[Row], sample: &Sample) -> Vec<Option<bool>> {
        let alone = |row: &Row| -> Option<bool> {
            if row.is_empty() {
                return None;
            }
            let one = Draft {
                id: Some("one".into()),
                title: "One".into(),
                description: String::new(),
                techniques: Vec::new(),
                harmless: Vec::new(),
                join: Join::All,
                rows: vec![row.clone()],
                unless: Vec::new(),
                catch: Vec::new(),
                pass: Vec::new(),
                rest: BTreeMap::new(),
                ..self.clone()
            };
            let rule = Rule::parse(&one.write().ok()?).ok()?;
            Some(rule.matches(&View::new(&event(&self.category, sample.clone()))))
        };
        rows.iter().map(alone).collect()
    }
}

/// The conditions of a rule with numbers and yes or no written as texts.
fn plain(detection: &Mapping) -> Mapping {
    fn texts(value: &Yaml) -> Yaml {
        match value {
            Yaml::Number(n) => Yaml::String(n.to_string()),
            Yaml::Bool(b) => Yaml::String(b.to_string()),
            Yaml::Sequence(items) => Yaml::Sequence(items.iter().map(texts).collect()),
            Yaml::Mapping(m) => Yaml::Mapping(m.iter().map(|(k, v)| (k.clone(), texts(v))).collect()),
            other => other.clone(),
        }
    }
    detection.iter().map(|(k, v)| (k.clone(), texts(v))).collect()
}

fn event(category: &str, fields: Sample) -> Event {
    Event { ts: 0, category: category.into(), gaps: Gaps::NONE, fields }
}

// --- trying it

/// The examples that came with other rules: what each author thought of as
/// harmless, but close to an attack, and as an attack.
#[derive(Default, Serialize)]
struct Known {
    looked: usize,
    count: usize,
    hits: Vec<Value>,
}

#[derive(Deserialize)]
struct Tests {
    #[serde(default, rename = "match")]
    hits: Vec<Sample>,
    #[serde(default)]
    ignore: Vec<Sample>,
}

fn among_known(catalog: &Catalog, rule: &Rule) -> (Known, Known) {
    let (mut harmless, mut attacks) = (Known::default(), Known::default());
    let mut seen = BTreeSet::new();
    let of_kind = |c: &str| rule.categories().contains(&c);
    for (other, entry) in &catalog.rules {
        // Reading thousands of rules without examples would take a while.
        if *other == rule.id || !of_kind(&entry.category) || !entry.text.contains("\ntests:") {
            continue;
        }
        let raw: Option<Mapping> = serde_yaml_ng::from_str(&entry.text).ok();
        let tests = raw.and_then(|mut r| serde_yaml_ng::from_value::<Tests>(r.remove("tests")?).ok());
        let Some(tests) = tests else { continue };
        for (known, samples) in [(&mut harmless, tests.ignore), (&mut attacks, tests.hits)] {
            for sample in samples {
                if !seen.insert(json!(sample).to_string()) {
                    continue;
                }
                known.looked += 1;
                let event = event(&entry.category, sample);
                let view = View::new(&event);
                if rule.matches(&view) {
                    known.count += 1;
                    if known.hits.len() < SHOWN {
                        known.hits.push(json!({ "rule": other, "title": entry.title, "why": rule.explain(&view) }));
                    }
                }
            }
        }
    }
    (harmless, attacks)
}

// --- the portal's requests

/// Either the form or the text itself.
#[derive(Deserialize)]
struct Try {
    draft: Option<Draft>,
    #[serde(default)]
    text: String,
    /// More examples, for a rule that is written as text.
    #[serde(default)]
    catch: Vec<Sample>,
    #[serde(default)]
    pass: Vec<Sample>,
    /// Also look at what the machines told, which takes longer.
    #[serde(default)]
    past: bool,
}

fn try_out(catalog: &Catalog, store: &Store, t: Try) -> Result<Value> {
    // An example that fails is what people want to hear about, one by one. So
    // the rule is read without its examples first.
    let bare = |d: &Draft| Draft { catch: Vec::new(), pass: Vec::new(), ..d.clone() };
    let (text, text_to_read) = match &t.draft {
        Some(draft) => (draft.write()?, bare(draft).write()?),
        None => (t.text.clone(), t.text.clone()),
    };
    let mut finding = own::read(catalog, text_to_read, "maker");
    if text.len() > own::MAX_TEXT && finding.problem.is_none() {
        let most = own::MAX_TEXT / 1024;
        finding.problem = Some(format!("With its examples, the rule is longer than {most} KB. Shorten or remove some."));
    }
    let mut out = json!({
        "id": finding.rule, "text": text, "problem": finding.problem, "hints": finding.hints, "replaces": finding.replaces,
    });
    if t.draft.is_none() {
        out["draft"] = json!(Draft::read(&finding.text));
    }
    let Ok(rule) = Rule::parse(&finding.text) else { return Ok(out) };
    // Then everything below is about the events that count, not about alerts.
    out["counts"] = json!(rule.count.as_ref().map(|c| c.describe()));
    let (catch, pass) = t.draft.as_ref().map_or((&t.catch, &t.pass), |d| (&d.catch, &d.pass));
    ensure!(catch.len() + pass.len() <= MAX_SAMPLES, "At most {MAX_SAMPLES} examples fit in one rule.");
    let judged = |samples: &[Sample]| -> Vec<Value> {
        let one = |sample: &Sample| {
            let event = event(&rule.category, sample.clone());
            let rows = |of: fn(&Draft) -> &Vec<Row>| t.draft.as_ref().map(|d| d.verdicts(of(d), sample));
            json!({
                "matches": !sample.is_empty() && rule.matches(&View::new(&event)), "empty": sample.is_empty(),
                "rows": rows(|d| &d.rows), "unless": rows(|d| &d.unless),
            })
        };
        samples.iter().map(one).collect()
    };
    out["catch"] = json!(judged(catch));
    out["pass"] = json!(judged(pass));
    let (harmless, attacks) = among_known(catalog, &rule);
    (out["harmless"], out["attacks"]) = (json!(harmless), json!(attacks));
    if t.past {
        out["past"] = json!(trial::among_past(store, &rule)?);
    }
    Ok(out)
}

async fn attempt(State(app): Shared, Json(t): Json<Try>) -> Answer {
    let result = tokio::task::spawn_blocking(move || try_out(&app.catalog(), &app.store, t)).await?;
    match result {
        Ok(found) => ok(found),
        Err(e) => Ok(refuse(StatusCode::BAD_REQUEST, &format!("{e:#}"))),
    }
}

/// A rule of one's own, for changing it.
async fn open(State(app): Shared, Path(id): Path<String>) -> Answer {
    let Some(own) = app.store.own_rules()?.into_iter().find(|o| o.rule == id) else {
        return Ok(refuse(StatusCode::NOT_FOUND, "Only your own rules can be changed here."));
    };
    let mode = own.setting.mode.unwrap_or(Mode::On);
    ok(json!({ "text": own.text, "draft": Draft::read(&own.text), "file": own.file, "mode": mode }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::tests::small_catalog;

    fn row(field: &str, how: How, values: &[&str]) -> Row {
        Row { field: field.into(), how, values: values.iter().map(|v| v.to_string()).collect() }
    }

    fn draft(rows: Vec<Row>) -> Draft {
        Draft {
            id: Some("mine".into()), title: "Mine: a \"test\"".into(), description: "What it's for\nin two lines".into(),
            level: Level::High, techniques: vec!["T1059.001".into()], harmless: vec!["Backups".into()],
            category: "process_creation".into(), join: Join::All, rows, unless: Vec::new(), catch: Vec::new(), pass: Vec::new(),
            rest: BTreeMap::new(),
        }
    }

    fn sample(fields: &[(&str, &str)]) -> Sample {
        fields.iter().map(|(k, v)| (k.to_string(), json!(v))).collect()
    }

    fn catches(d: &Draft, fields: &[(&str, &str)]) -> bool {
        let rule = Rule::parse(&d.write().unwrap()).unwrap();
        rule.matches(&View::new(&event(&d.category, sample(fields))))
    }

    #[test]
    fn texts_mean_themselves() {
        let odd = [r"\\server\share", r"C:\a*b\?.exe", r"end\", r"\*", r"\\", "*", "'q' \"d\" # : - {x}", "yes", "4624", "~", "ünï", " lead"];
        for text in odd {
            assert_eq!(meant(&written(text, false)), Some((text.to_string(), false)));
            for how in [How::Is, How::Contains, How::Starts, How::Ends, How::Every] {
                let d = draft(vec![row("CommandLine", how, &[text])]);
                assert!(catches(&d, &[("CommandLine", text)]), "{how:?} {text}: {}", d.write().unwrap());
                assert!(!catches(&d, &[("CommandLine", "something else")]), "{how:?} {text}");
                assert_eq!(Draft::read(&d.write().unwrap()), Some(d));
            }
        }
        let d = draft(vec![row("Image", How::Pattern, &[r"C:\Users\*\x.exe"])]);
        assert!(catches(&d, &[("Image", r"c:\users\me\X.EXE")]) && !catches(&d, &[("Image", r"C:\Users\x.exe")]));
        assert_eq!(Draft::read(&d.write().unwrap()), Some(d));
    }

    /// The order may change, what the rule does may not.
    fn comes_back(d: &Draft) {
        let back = Draft::read(&d.write().unwrap()).unwrap();
        let size = |d: &Draft| (d.rows.len(), d.unless.len());
        assert_eq!((back.detection().unwrap(), size(&back)), (d.detection().unwrap(), size(d)));
    }

    #[test]
    fn conditions_join_as_the_form_says() {
        let word = |w: &str| row("CommandLine", How::Contains, &[w]);
        // The same part in the same way twice does not fit into one block.
        let mut d = draft(vec![word("one"), word("two"), row("Image", How::Ends, &[r"\a.exe", r"\b.exe"])]);
        let line = |text: &'static str| [("CommandLine", text), ("Image", r"C:\b.exe")];
        assert!(catches(&d, &line("one two")) && !catches(&d, &line("one")));
        d.unless = vec![word("fine"), row("User", How::Is, &["SYSTEM"])];
        assert!(catches(&d, &line("one two")) && !catches(&d, &line("one two fine")));
        assert!(!catches(&d, &[("CommandLine", "one two"), ("Image", r"C:\a.exe"), ("User", "system")]));
        comes_back(&d);
        d.join = Join::Any;
        assert!(catches(&d, &[("CommandLine", "two")]) && !catches(&d, &[("CommandLine", "two fine")]));
        comes_back(&d);
        d.rows = vec![row("CommandLine", How::Every, &["one", "two"])];
        assert!(catches(&d, &line("two one")) && !catches(&d, &line("two")));
        d.join = Join::All;
        d.category = "service:security".into();
        assert_eq!(Draft::read(&d.write().unwrap()), Some(d));
    }

    #[test]
    fn unfinished_and_oversized_forms_are_refused() {
        assert!(draft(vec![]).write().is_err());
        assert!(draft(vec![row("Image", How::Is, &["", " "])]).write().is_err());
        assert!(draft(vec![row("Image|re", How::Is, &["x"])]).write().is_err());
        assert!(draft(vec![row("", How::Is, &["x"])]).write().is_err());
        assert!(draft(vec![row("Image", How::Is, &["x"]); MAX_ROWS + 1]).write().is_err());
        assert!(draft(vec![row("Image", How::Is, &["x"; MAX_VALUES + 1])]).write().is_err());
        assert!(draft(vec![row("Image", How::Is, &["x".repeat(MAX_VALUE + 1).as_str()])]).write().is_err());
    }

    #[test]
    fn what_the_form_cannot_say_stays_text() {
        let body = |detection: &str| format!("title: T\nid: t\nlevel: low\nlogsource: {{category: process_creation}}\ndetection: {detection}\n");
        let simple = body("{selection: {Image: 'C:\\a.exe'}, condition: selection}");
        assert!(Draft::read(&simple).is_some_and(|d| d.rows == [row("Image", How::Is, &[r"C:\a.exe"])]));
        for hard in [
            "{selection: {Image|re: a}, condition: selection}",
            "{selection: {Image: a}, timeframe: 5m, condition: selection | count() by User >= 5}",
            "{selection: {Image|contains: 'a*b'}, condition: selection}",
            "{selection: {Image: null}, condition: selection}",
            "{selection: {Image: a}, other: {Image: b}, condition: selection and not other}",
            "{selection: [a, b], condition: selection}",
            "{selection: {CommandLine|contains: \"a\\nb\"}, condition: selection}",
        ] {
            assert!(Rule::parse(&body(hard)).is_ok(), "{hard}");
            assert_eq!(Draft::read(&body(hard)), None, "{hard}");
        }
    }

    #[test]
    fn a_rule_keeps_what_the_form_does_not_show() {
        let text = "title: T\nid: t\nauthor: Jane Doe\nlicense: DRL 1.1\nstatus: stable\nreferences:\n- https://example.org/a\ndate: 2020-11-08\ntags: [attack.execution, attack.t1059.001, cve.2024-1]\nlevel: low\nlogsource: {product: windows, service: security}\ndetection: {selection: {EventID: 4625, Failed: false}, condition: selection}\n";
        let mut d = Draft::read(text).unwrap();
        assert_eq!((d.techniques.join(" "), &d.rows[0].values[0]), ("T1059.001".to_string(), &"4625".to_string()));
        d.level = Level::High;
        let out: Mapping = serde_yaml_ng::from_str(&d.write().unwrap()).unwrap();
        for (key, value) in [("author", "Jane Doe"), ("license", "DRL 1.1"), ("status", "stable"), ("date", "2020-11-08"), ("level", "high")] {
            assert_eq!(out[key], Yaml::from(value), "{key}");
        }
        assert_eq!(out["references"][0], Yaml::from("https://example.org/a"));
        let tags = json!(out["tags"]).to_string();
        assert!(tags.contains("attack.execution") && tags.contains("t1059.001") && tags.contains("cve.2024-1"), "{tags}");
        assert_eq!(Rule::parse(&d.write().unwrap()).unwrap().author.as_deref(), Some("Jane Doe"));
        assert_eq!(Draft::read(&d.write().unwrap()), Some(d));
        // A source that the form cannot name stays text.
        assert_eq!(Draft::read(&text.replace("service: security", "service: security, definition: x")), None);
        let many = format!("{text}tests:\n  match:\n{}", "  - {EventID: 4625, Failed: 'false'}\n".repeat(MAX_SAMPLES + 1));
        assert!(Rule::parse(&many).is_ok() && Draft::read(&many).is_none());
    }

    fn attempt(draft: &Draft) -> Value {
        let t = Try { draft: Some(draft.clone()), text: String::new(), catch: vec![], pass: vec![], past: true };
        try_out(&small_catalog(), &Store::in_memory(), t).unwrap()
    }

    #[test]
    fn examples_say_which_condition_is_in_the_way() {
        let mut d = draft(vec![row("Image", How::Ends, &[r"\a.exe"]), row("CommandLine", How::Contains, &["x"]), row("User", How::Is, &[""])]);
        d.unless = vec![row("CommandLine", How::Contains, &["fine"])];
        d.catch = vec![
            sample(&[("Image", r"C:\a.exe"), ("CommandLine", "a x")]),
            sample(&[("Image", r"C:\a.exe"), ("CommandLine", "a")]),
            sample(&[]),
        ];
        d.pass = vec![sample(&[("Image", r"C:\a.exe"), ("CommandLine", "x fine")])];
        let out = attempt(&d);
        assert!(out["problem"].is_null(), "{out}");
        assert_eq!(out["catch"][0]["matches"], true);
        assert_eq!(out["catch"][1], json!({ "matches": false, "empty": false, "rows": [true, false, null], "unless": [false] }));
        assert_eq!(out["catch"][2]["empty"], true);
        assert_eq!((&out["pass"][0]["matches"], &out["pass"][0]["unless"]), (&json!(false), &json!([true])));
        // What is saved carries its examples, and is checked against them.
        assert!(Rule::parse(out["text"].as_str().unwrap()).unwrap_err().to_string().contains("own test failed"));
        d.catch.truncate(1);
        d.rows.truncate(2);
        assert!(Rule::parse(&d.write().unwrap()).unwrap().tested);
        assert_eq!(Draft::read(&d.write().unwrap()), Some(d));
    }

    #[test]
    fn every_rule_that_comes_with_examples_is_a_test() {
        let d = draft(vec![row("Image", How::Contains, &["e"])]);
        let rule = Rule::parse(&d.write().unwrap()).unwrap();
        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let catalog = Catalog::load(&folder).unwrap();
        let (harmless, attacks) = among_known(&catalog, &rule);
        assert!(harmless.looked > 50 && attacks.looked > 50, "{} {}", harmless.looked, attacks.looked);
        assert!(harmless.count > 0 && harmless.hits.len() <= SHOWN);
    }
}
