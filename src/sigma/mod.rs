//! Compiler and matcher for a practical subset of the Sigma rule format.
//!
//! Anything outside the subset is a load error. A rule that silently never
//! matches is worse than one that refuses to load.

mod condition;
mod count;
mod selection;

pub use count::{Count, Tallies, TREE};
pub use selection::View;

use crate::event::{Event, Gaps};
use anyhow::{anyhow, bail, ensure, Context, Result};
use condition::Expr;
use selection::{all, any, Selection, Verdict};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Mapping;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Deserialize)]
struct RawRule {
    id: String,
    title: String,
    level: Level,
    #[serde(default)]
    status: String,
    author: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    logsource: LogSource,
    detection: Mapping,
    #[serde(default)]
    tests: Tests,
}

#[derive(Deserialize)]
struct LogSource {
    category: Option<String>,
    product: Option<String>,
    service: Option<String>,
}

type Fields = BTreeMap<String, serde_json::Value>;

/// Sample events shipped inside a rule. Not part of Sigma, which allows extra
/// keys, so rules stay valid elsewhere and public rules load without tests.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tests {
    #[serde(default, rename = "match")]
    hits: Vec<Fields>,
    #[serde(default)]
    ignore: Vec<Fields>,
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub level: Level,
    pub status: String,
    /// Kept with every alert, as the Detection Rule License requires.
    pub author: Option<String>,
    pub tags: Vec<String>,
    /// A Sigma category, or `service:<name>` for a Windows log channel.
    pub category: String,
    /// Whether the rule ships samples of both what it catches and what it ignores.
    pub tested: bool,
    /// How many matching events it takes, if one is not enough.
    pub count: Option<Count>,
    selections: Vec<Selection>,
    condition: Expr,
    /// Known harmless matches, from the exceptions file.
    exceptions: Vec<Selection>,
}

impl Rule {
    pub fn parse(text: &str) -> Result<Rule> {
        let raw: RawRule = serde_yaml_ng::from_str(text)?;
        if let Some(p) = raw.logsource.product.as_deref() {
            ensure!(p == "windows", "unsupported logsource product '{p}'");
        }
        let category = match (raw.logsource.category, raw.logsource.service) {
            (Some(c), None) => c,
            (None, Some(s)) => format!("service:{s}"),
            (Some(_), Some(_)) => bail!("logsource with both category and service"),
            (None, None) => bail!("logsource has neither category nor service"),
        };

        let mut names = Vec::new();
        let mut selections = Vec::new();
        let (mut condition, mut timeframe) = (None, None);
        for (key, value) in &raw.detection {
            let key = key.as_str().context("detection keys must be strings")?;
            match key {
                "condition" => {
                    condition = Some(value.as_str().context("condition must be a single string")?)
                }
                "timeframe" => timeframe = Some(value.as_str().context("timeframe must be like 5m")?),
                _ => {
                    let sel = Selection::compile(value)
                        .with_context(|| format!("in selection '{key}'"))?;
                    names.push(key.to_string());
                    selections.push(sel);
                }
            }
        }
        let condition = condition.context("detection.condition is missing")?;
        let (condition, count) = match (condition.split_once('|'), timeframe) {
            (Some((each, count)), Some(time)) => {
                let count = Count::parse(count, time).with_context(|| format!("in condition '{condition}'"))?;
                (each, Some(count))
            }
            (Some(_), None) => bail!("a count needs a timeframe"),
            (None, Some(_)) => bail!("a timeframe needs a count in the condition"),
            (None, None) => (condition, None),
        };
        let condition = Expr::parse(condition, &names)
            .with_context(|| format!("in condition '{condition}'"))?;
        let rule = Rule {
            id: raw.id,
            title: raw.title,
            level: raw.level,
            status: raw.status,
            author: raw.author,
            tags: raw.tags,
            category,
            tested: !raw.tests.hits.is_empty() && !raw.tests.ignore.is_empty(),
            count,
            selections,
            condition,
            exceptions: Vec::new(),
        };
        for (samples, want) in [(raw.tests.hits, true), (raw.tests.ignore, false)] {
            for (i, fields) in samples.into_iter().enumerate() {
                let event = Event { ts: 0, category: rule.category.clone(), gaps: Gaps::NONE, fields };
                let list = if want { "match" } else { "ignore" };
                let got = rule.matches(&View::new(&event));
                ensure!(got == want, "own test failed: {list} #{}", i + 1);
                let lacks = rule.count.iter().flat_map(Count::fields).find(|f| want && event.text(f).is_none());
                if let Some(field) = lacks {
                    bail!("own test failed: match #{} has no {field}, which is counted", i + 1);
                }
            }
        }
        Ok(rule)
    }

    /// Event categories this rule applies to. Sigma's `registry_event` stands
    /// for every kind of registry change. Renaming a file also puts one at a
    /// new path, so it must not be a way around the rules for new files.
    pub fn categories(&self) -> Vec<&str> {
        match self.category.as_str() {
            "registry_event" => vec![
                "registry_event",
                "registry_add",
                "registry_set",
                "registry_delete",
                "registry_rename",
            ],
            "file_event" => vec!["file_event", "file_rename"],
            other => vec![other],
        }
    }

    /// For a rule that counts: whether the event is one that counts.
    pub fn matches(&self, view: &View) -> bool {
        self.categories().contains(&view.category()) && self.detects(view) == Some(true)
    }

    /// Like [`Rule::matches`], but `None` if the event does not say enough.
    pub fn verdict(&self, view: &View) -> Option<bool> {
        if self.categories().contains(&view.category()) { self.detects(view) } else { Some(false) }
    }

    fn detects(&self, view: &View) -> Verdict {
        let excepted = || any(self.exceptions.iter().map(|e| e.eval(view)));
        match self.condition.eval(&self.selections, view) {
            Some(false) => Some(false),
            // What is to be counted must be known, too.
            Some(true) if self.counted().any(|f| view.hidden(f)) => None,
            hit => all([hit, excepted().map(|e| !e)].into_iter()),
        }
    }

    /// The fields that a rule with a count needs from each event.
    pub fn counted(&self) -> impl Iterator<Item = &String> {
        self.count.iter().flat_map(Count::fields).filter(|f| *f != TREE)
    }

    /// Whether the rule can fire on events that never tell certain things.
    pub fn can_fire(&self, gaps: Gaps) -> bool {
        gaps.is_empty()
            || self.condition.outcomes(&self.selections, gaps).yes && !self.counted().any(|f| gaps.hide(f))
    }

    /// The field values that made the rule match, for showing to an analyst.
    pub fn explain(&self, view: &View) -> Vec<String> {
        let mut out = Vec::new();
        self.condition.explain(&self.selections, view, &mut out);
        out
    }
}

/// Rules indexed by the events they apply to.
#[derive(Default)]
pub struct RuleSet {
    rules: Vec<Rule>,
    by_category: HashMap<String, Vec<usize>>,
}

impl RuleSet {
    pub fn new(rules: Vec<Rule>) -> Self {
        let mut by_category: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, rule) in rules.iter().enumerate() {
            for category in rule.categories() {
                by_category.entry(category.to_string()).or_default().push(i);
            }
        }
        RuleSet { rules, by_category }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn matching<'a>(&'a self, event: &Event) -> Vec<(&'a Rule, Vec<String>)> {
        self.judge(event).0
    }

    /// The rules that match, and whether others need to know more that can be
    /// looked up.
    pub fn judge<'a>(&'a self, event: &Event) -> (Vec<(&'a Rule, Vec<String>)>, bool) {
        let (mut hits, mut open) = (Vec::new(), false);
        let Some(ids) = self.by_category.get(&event.category) else { return (hits, open) };
        let view = View::new(event);
        for rule in ids.iter().map(|i| &self.rules[*i]) {
            match rule.detects(&view) {
                Some(true) => hits.push((rule, rule.explain(&view))),
                Some(false) => {}
                None => open |= event.gaps != event.gaps.for_good() && rule.can_fire(event.gaps.for_good()),
            }
        }
        (hits, open)
    }
}

/// Name of the file that silences known harmless matches. It keeps tuning
/// apart from the rules, so public rules can be updated without losing it.
pub const EXCEPTIONS_FILE: &str = "exceptions.yml";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownHarmless {
    pub rule: String,
    /// Required, so every blind spot stays explained.
    pub reason: String,
    pub when: Mapping,
}

impl KnownHarmless {
    /// The entries of an exceptions file.
    pub fn parse(text: &str) -> Result<Vec<KnownHarmless>> {
        Ok(serde_yaml_ng::from_str(text)?)
    }

    /// Attaches the exception to its rule. Mistakes are errors: an exception
    /// that quietly does nothing, or hides too much, should never go unnoticed.
    pub fn apply(&self, rules: &mut [Rule]) -> Result<()> {
        ensure!(!self.reason.trim().is_empty(), "exception for {} has no reason", self.rule);
        let when = Selection::compile(&serde_yaml_ng::Value::Mapping(self.when.clone()))
            .with_context(|| format!("in exception for {}", self.rule))?;
        let rule = rules
            .iter_mut()
            .find(|r| r.id == self.rule)
            .with_context(|| format!("exception for unknown rule {}", self.rule))?;
        rule.exceptions.push(when);
        Ok(())
    }
}

/// A rule without what only people read, for sending to sensors. Keeps the
/// author, whom alerts must name.
pub fn essential(text: &str) -> Result<String> {
    const NEEDED: [&str; 8] = ["id", "title", "level", "status", "author", "tags", "logsource", "detection"];
    let mut rule: Mapping = serde_yaml_ng::from_str(text)?;
    rule.retain(|key, value| !value.is_null() && key.as_str().is_some_and(|k| NEEDED.contains(&k)));
    // JSON is also YAML.
    Ok(serde_json::to_string(&rule)?)
}

fn apply_exceptions(text: &str, rules: &mut [Rule]) -> Result<()> {
    KnownHarmless::parse(text)?.iter().try_for_each(|known| known.apply(rules))
}

/// Files that did not load, and why.
pub type Rejected = Vec<(PathBuf, anyhow::Error)>;

/// Every `.yml`/`.yaml` file under `dir`, in a stable order.
pub fn rule_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).with_context(|| format!("reading {}", d.display()))? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

/// Loads every rule under `dir`. Bad rules are reported, not fatal.
pub fn load_dir(dir: &Path) -> Result<(Vec<Rule>, Rejected)> {
    let mut rules: Vec<Rule> = Vec::new();
    let mut seen = HashSet::new();
    let mut errors = Vec::new();
    let (exceptions, files): (Vec<_>, Vec<_>) = rule_files(dir)?
        .into_iter()
        .partition(|p| p.file_name().is_some_and(|n| n == EXCEPTIONS_FILE));
    for path in files {
        let parsed = std::fs::read_to_string(&path)
            .map_err(anyhow::Error::from)
            .and_then(|text| Rule::parse(&text));
        match parsed {
            Ok(r) if !seen.insert(r.id.clone()) => {
                errors.push((path, anyhow!("duplicate rule id '{}'", r.id)))
            }
            Ok(r) => rules.push(r),
            Err(e) => errors.push((path, e)),
        }
    }
    for path in exceptions {
        let applied = std::fs::read_to_string(&path)
            .map_err(anyhow::Error::from)
            .and_then(|text| apply_exceptions(&text, &mut rules));
        if let Err(e) = applied {
            errors.push((path, e));
        }
    }
    Ok((rules, errors))
}

#[cfg(test)]
mod tests;
