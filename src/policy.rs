//! What the portal decides about rules: which ones run, how loud they are, and
//! which matches are known to be harmless.
//!
//! Sensor and server share this code, so the portal's preview of an exception
//! shows what the sensor will really do.

use crate::engine::Alert;
use crate::sigma::{KnownHarmless, Level, Rule, RuleSet};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_CONDITIONS: usize = 10;
const MAX_VALUE: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    On,
    /// Matches are recorded, but raise no alert and count towards no incident.
    Quiet,
    Off,
}

/// Everything about rules except the rules themselves.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Tuning {
    pub quiet: BTreeSet<String>,
    /// Only for detections that are part of the program. Other rules that are
    /// off are not sent at all.
    pub off: BTreeSet<String>,
    pub levels: BTreeMap<String, Level>,
    pub exceptions: Vec<Exception>,
}

/// What the server wants a sensor to do.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    /// Changes whenever anything below changes.
    pub version: String,
    /// Names the set of rules, which is large and fetched only when needed.
    pub bundle: String,
    pub tuning: Tuning,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Bundle {
    pub bundle: String,
    /// Each rule as [`crate::sigma::essential`] shortens it.
    pub rules: Vec<String>,
    pub harmless: Vec<KnownHarmless>,
}

impl Bundle {
    /// The usable rules, and what was wrong with the others.
    pub fn compile(&self) -> (RuleSet, Vec<String>) {
        let mut rules: Vec<Rule> = Vec::new();
        let mut rejected = Vec::new();
        for text in &self.rules {
            match Rule::parse(text) {
                Ok(rule) => rules.push(rule),
                Err(e) => {
                    let start: String = text.chars().take(80).collect();
                    rejected.push(format!("{start}: {e:#}"));
                }
            }
        }
        for known in &self.harmless {
            if let Err(e) = known.apply(&mut rules) {
                rejected.push(format!("{e:#}"));
            }
        }
        (RuleSet::new(rules), rejected)
    }
}

/// Matches that someone looked at and found harmless.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exception {
    pub id: i64,
    /// Every rule, if missing.
    pub rule: Option<String>,
    /// All of these must hold.
    pub when: Vec<Condition>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    pub field: Field,
    pub how: How,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Field {
    /// Full path of the program that did it.
    Program,
    Command,
    /// The program that started it.
    Parent,
    /// Any program further up.
    Ancestor,
    /// A line of the reasons or of the log record, such as `TargetObject = HKLM\...`.
    Detail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum How {
    Is,
    Starts,
    Ends,
    Contains,
}

/// The parts of an alert that an exception can look at.
pub struct Facts<'a> {
    rule: &'a str,
    program: &'a str,
    command: &'a str,
    /// From the oldest known ancestor down to the program itself.
    lineage: Vec<&'a str>,
    details: Vec<&'a str>,
}

impl<'a> From<&'a Alert> for Facts<'a> {
    fn from(a: &'a Alert) -> Self {
        Facts {
            rule: &a.rule_id,
            program: &a.image,
            command: &a.command_line,
            lineage: a.lineage.iter().map(String::as_str).collect(),
            details: a.why.iter().chain(&a.record).map(String::as_str).collect(),
        }
    }
}

/// An alert as the server stores it.
impl<'a> From<&'a Value> for Facts<'a> {
    fn from(a: &'a Value) -> Self {
        let text = |name: &str| a[name].as_str().unwrap_or("");
        let list = |name: &str| a[name].as_array().into_iter().flatten().filter_map(Value::as_str);
        Facts {
            rule: text("rule_id"),
            program: text("image"),
            command: text("command_line"),
            lineage: list("lineage").collect(),
            details: list("why").chain(list("record")).collect(),
        }
    }
}

impl Condition {
    fn holds(&self, facts: &Facts) -> bool {
        let wanted = self.value.to_lowercase();
        let fits = |text: &str| {
            let text = text.to_lowercase();
            match self.how {
                How::Is => text == wanted,
                How::Starts => text.starts_with(&wanted),
                How::Ends => text.ends_with(&wanted),
                How::Contains => text.contains(&wanted),
            }
        };
        let above = &facts.lineage[..facts.lineage.len().saturating_sub(1)];
        match self.field {
            Field::Program => fits(facts.program),
            Field::Command => fits(facts.command),
            Field::Parent => above.last().is_some_and(|p| fits(p)),
            Field::Ancestor => above.iter().any(|p| fits(p)),
            Field::Detail => facts.details.iter().any(|d| fits(d)),
        }
    }
}

impl Exception {
    pub fn covers(&self, facts: &Facts) -> bool {
        self.rule.as_deref().is_none_or(|r| r == facts.rule)
            && !self.when.is_empty()
            && self.when.iter().all(|c| c.holds(facts))
    }

    /// Refuses exceptions that would hide far more than anyone intends.
    pub fn check(&self) -> Result<()> {
        ensure!(!self.when.is_empty(), "Say what the exception applies to.");
        ensure!(self.when.len() <= MAX_CONDITIONS, "Use at most {MAX_CONDITIONS} conditions.");
        for c in &self.when {
            ensure!(!c.value.trim().is_empty(), "A condition has no text.");
            ensure!(c.value.chars().count() <= MAX_VALUE, "A condition is too long.");
        }
        if self.rule.is_none() {
            let exact = |c: &Condition| c.field == Field::Program && c.how == How::Is && c.value.contains('\\');
            ensure!(
                self.when.iter().any(exact),
                "An exception for every rule needs the full path of one program."
            );
        }
        Ok(())
    }

    /// Ways in which an attacker could use this exception to hide.
    pub fn risks(&self) -> Vec<&'static str> {
        let mut risks = Vec::new();
        let place = |c: &&Condition| c.field == Field::Program && matches!(c.how, How::Is | How::Starts);
        match self.when.iter().find(place) {
            None => risks.push("It does not say where the program is, so any program can pass by using the same name or words."),
            Some(c) if anyone_can_write(&c.value) => {
                risks.push("Programs without administrator rights can put files in this folder, so an attacker could too.")
            }
            Some(_) => {}
        }
        if self.rule.is_none() {
            risks.push("It silences every rule for this program.");
        }
        if self.when.iter().any(|c| c.field == Field::Program && runs_anything(&c.value)) && self.when.len() == 1 {
            risks.push("This program runs whatever it is told to. Add a condition on the command or the parent program.");
        }
        risks
    }
}

/// Folders that ordinary accounts cannot change, unless Windows is set up oddly.
fn anyone_can_write(path: &str) -> bool {
    let path = path.to_lowercase();
    let guarded = [r"c:\windows\", r"c:\program files\", r"c:\program files (x86)\"];
    let open = [r"c:\windows\temp\", r"c:\windows\tasks\", r"c:\windows\system32\spool\drivers\color\"];
    !guarded.iter().any(|g| path.starts_with(g)) || open.iter().any(|o| path.starts_with(o))
}

fn runs_anything(path: &str) -> bool {
    const RUNNERS: [&str; 17] = [
        "powershell.exe", "pwsh.exe", "cmd.exe", "bash.exe", "wsl.exe", "python.exe", "pythonw.exe", "node.exe",
        "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe", "wmic.exe",
        "java.exe", "svchost.exe",
    ];
    let name = path.rsplit('\\').next().unwrap_or(path);
    RUNNERS.iter().any(|r| r.eq_ignore_ascii_case(name))
}

/// What to do with a match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Alert,
    Record,
    /// Known to be harmless, by the exception with this number.
    Excepted(i64),
    Drop,
}

impl Tuning {
    /// Judges a match and gives it the level chosen for its rule.
    pub fn judge(&self, alert: &mut Alert) -> Verdict {
        if let Some(level) = self.levels.get(&alert.rule_id) {
            alert.level = *level;
        }
        self.verdict(&Facts::from(&*alert))
    }

    pub fn verdict(&self, facts: &Facts) -> Verdict {
        if self.off.contains(facts.rule) {
            Verdict::Drop
        } else if let Some(known) = self.exceptions.iter().find(|e| e.covers(facts)) {
            Verdict::Excepted(known.id)
        } else if self.quiet.contains(facts.rule) {
            Verdict::Record
        } else {
            Verdict::Alert
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn exception(rule: Option<&str>, when: &[(Field, How, &str)]) -> Exception {
        let when = when.iter().map(|(field, how, value)| Condition { field: *field, how: *how, value: value.to_string() });
        Exception { id: 1, rule: rule.map(String::from), when: when.collect() }
    }

    fn alert() -> Value {
        json!({
            "rule_id": "r1",
            "image": r"C:\Program Files\Backup\Backup.exe",
            "command_line": "backup.exe /all",
            "lineage": [r"C:\Windows\explorer.exe", r"C:\Tools\menu.exe", r"C:\Program Files\Backup\Backup.exe"],
            "why": [r"TargetObject = HKLM\Software\Run\x"],
        })
    }

    #[test]
    fn exception_covers_only_what_it_says() {
        let a = alert();
        let covers = |rule, when: &[(Field, How, &str)]| exception(rule, when).covers(&Facts::from(&a));
        let path = r"c:\program files\backup\BACKUP.exe";
        assert!(covers(Some("r1"), &[(Field::Program, How::Is, path)]), "Windows ignores case");
        assert!(covers(None, &[(Field::Program, How::Is, path)]));
        assert!(!covers(Some("r2"), &[(Field::Program, How::Is, path)]));
        assert!(!covers(Some("r1"), &[(Field::Program, How::Is, path), (Field::Command, How::Contains, "/one")]));
        assert!(covers(Some("r1"), &[(Field::Parent, How::Ends, r"\menu.exe")]));
        assert!(!covers(Some("r1"), &[(Field::Parent, How::Ends, r"\explorer.exe")]));
        assert!(covers(Some("r1"), &[(Field::Ancestor, How::Ends, r"\explorer.exe")]));
        assert!(!covers(Some("r1"), &[(Field::Ancestor, How::Ends, r"\backup.exe")]), "not above itself");
        assert!(covers(Some("r1"), &[(Field::Detail, How::Contains, r"software\run\x")]));
        assert!(!covers(Some("r1"), &[]), "nothing said, nothing hidden");
    }

    #[test]
    fn careless_exceptions_are_refused_or_warned_about() {
        let path = r"C:\Program Files\Backup\backup.exe";
        assert!(exception(Some("r"), &[]).check().is_err());
        assert!(exception(Some("r"), &[(Field::Command, How::Contains, " ")]).check().is_err());
        assert!(exception(None, &[(Field::Program, How::Ends, r"\backup.exe")]).check().is_err());
        assert!(exception(None, &[(Field::Program, How::Is, path)]).check().is_ok());

        let risks = |when: &[(Field, How, &str)]| exception(Some("r"), when).risks().len();
        assert_eq!(risks(&[(Field::Program, How::Is, path)]), 0);
        assert_eq!(risks(&[(Field::Program, How::Ends, r"\backup.exe")]), 1);
        assert_eq!(risks(&[(Field::Program, How::Is, r"C:\Users\me\x.exe")]), 1);
        assert_eq!(risks(&[(Field::Program, How::Is, r"C:\Windows\Temp\x.exe")]), 1);
        let shell = (Field::Program, How::Is, r"C:\Windows\System32\cmd.exe");
        assert_eq!(risks(&[shell]), 1);
        assert_eq!(risks(&[shell, (Field::Command, How::Contains, "backup")]), 0);
    }
}
