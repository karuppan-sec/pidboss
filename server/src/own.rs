//! Rules that people upload in the portal, next to those that came with
//! PIDboss. They live in the database, so an update of the collection leaves
//! them alone, and the backup includes them.

use crate::rules::{log, put_setting, Catalog, Entry, Setting};
use crate::store::{hash, now, Store};
use crate::web::{ok, refuse, Answer, App, Shared};
use anyhow::{bail, ensure, Result};
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use edr::policy::Mode;
use edr::sigma::{self, Level, Rule};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::Arc;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS own_rules (
    rule TEXT PRIMARY KEY,
    file TEXT NOT NULL,
    text TEXT NOT NULL,
    changed INTEGER NOT NULL
);
";

pub const SOURCE: &str = "Your own";
const MAX_UPLOAD: usize = 4 * 1024 * 1024;
pub const MAX_TEXT: usize = 64 * 1024;
const MAX_AT_ONCE: usize = 500;
const MAX_KEPT: usize = 2_000;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/own", post(add))
        .route("/api/own/check", post(check))
        .route("/api/own/{id}/remove", post(remove))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD))
}

/// An uploaded rule with what was decided about it, enough to bring it back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Own {
    pub rule: String,
    pub title: String,
    pub file: String,
    pub text: String,
    pub setting: Setting,
}

impl Own {
    pub fn entry(&self) -> Result<Entry> {
        let rule = Rule::parse(&self.text)?;
        Ok(Entry {
            title: rule.title,
            level: rule.level,
            default: Mode::On,
            source: SOURCE.into(),
            category: rule.category,
            tags: rule.tags,
            why_off: String::new(),
            essential: sigma::essential(&self.text)?,
            text: self.text.clone(),
        })
    }
}

impl Store {
    pub fn own_rules(&self) -> Result<Vec<Own>> {
        let settings = self.settings()?;
        let db = self.db();
        let mut query = db.prepare("SELECT rule, file, text FROM own_rules ORDER BY rule")?;
        let rows = query.query_map([], |r| {
            let rule: String = r.get(0)?;
            Ok(Own { setting: settings.get(&rule), title: String::new(), file: r.get(1)?, text: r.get(2)?, rule })
        })?;
        let mut all: Vec<Own> = rows.collect::<rusqlite::Result<_>>()?;
        for own in &mut all {
            own.title = Rule::parse(&own.text).map_or_else(|_| own.rule.clone(), |r| r.title);
        }
        Ok(all)
    }

    /// Puts `after` in the place of `before`, and notes it in the history.
    pub fn change_own(&self, before: &[Own], after: &[Own], note: &str) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        for own in before {
            tx.execute("DELETE FROM own_rules WHERE rule = ?1", [&own.rule])?;
            put_setting(&tx, &Setting { rule: own.rule.clone(), mode: None, level: None })?;
        }
        for own in after {
            tx.execute("INSERT INTO own_rules VALUES (?1, ?2, ?3, ?4)", params![own.rule, own.file, own.text, now()])?;
            put_setting(&tx, &own.setting)?;
        }
        log(&tx, "own", &before, &after, note)?;
        tx.commit()?;
        Ok(())
    }

    /// Whether the uploaded rules still are as a change left them.
    pub fn own_unchanged(&self, before: &[Own], after: &[Own]) -> Result<bool> {
        let db = self.db();
        let text = |rule: &str| -> Result<Option<String>> {
            Ok(db.query_row("SELECT text FROM own_rules WHERE rule = ?1", [rule], |r| r.get(0)).optional()?)
        };
        for own in after {
            if text(&own.rule)?.as_ref() != Some(&own.text) {
                return Ok(false);
            }
        }
        for own in before.iter().filter(|b| !after.iter().any(|a| a.rule == b.rule)) {
            if text(&own.rule)?.is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

// --- reading what someone uploads

#[derive(Clone, Deserialize)]
struct Upload {
    name: String,
    text: String,
}

/// One rule of an upload, and what there is to say about it.
#[derive(Debug, Serialize)]
pub struct Finding {
    file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    title: String,
    level: Option<Level>,
    category: String,
    /// Takes the place of an uploaded rule with the same id.
    pub replaces: bool,
    /// Why it cannot be used.
    pub problem: Option<String>,
    pub hints: Vec<String>,
    /// With the id it was given, if it had none.
    #[serde(skip)]
    pub text: String,
}

/// One file may hold several rules, with lines of three dashes in between.
fn split(text: &str) -> Vec<String> {
    let mut parts = vec![String::new()];
    for line in text.trim_start_matches('\u{feff}').lines() {
        if line.trim_end() == "---" {
            parts.push(String::new());
        } else if let Some(last) = parts.last_mut() {
            last.push_str(line);
            last.push('\n');
        }
    }
    parts.retain(|p| p.lines().any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')));
    parts
}

/// The rule's text with an id, which many hand-written rules lack.
fn with_id(text: String) -> Result<String> {
    let raw: serde_yaml_ng::Mapping = serde_yaml_ng::from_str(&text)?;
    if raw.contains_key("id") {
        return Ok(text);
    }
    let id = &hash(&text)[..16];
    Ok(format!("id: own-{id}\n{text}"))
}

pub fn read(catalog: &Catalog, text: String, file: &str) -> Finding {
    let mut f = Finding {
        file: file.into(), rule: None, title: String::new(), level: None, category: String::new(), replaces: false,
        problem: None, hints: Vec::new(), text: String::new(),
    };
    let result = (|| {
        ensure!(text.len() <= MAX_TEXT, "It is longer than {} KB.", MAX_TEXT / 1024);
        f.text = with_id(text)?;
        // So that a broken rule can still be told from the others.
        let raw: serde_yaml_ng::Mapping = serde_yaml_ng::from_str(&f.text)?;
        f.title = raw.get("title").and_then(|t| t.as_str()).unwrap_or_default().chars().take(200).collect();
        let rule = Rule::parse(&f.text)?;
        (f.rule, f.title) = (Some(rule.id.clone()), rule.title.clone());
        (f.level, f.category) = (Some(rule.level), rule.category.clone());
        ensure!(
            (1..=100).contains(&rule.id.len()) && rule.id.bytes().all(|b| b.is_ascii_graphic()) && rule.id != "incident",
            "Its id must be plain letters and digits, such as a UUID."
        );
        match catalog.rules.get(&rule.id) {
            Some(known) if known.source == SOURCE => f.replaces = true,
            Some(known) => bail!(
                "PIDboss has this rule already ({}). Change it on its page, or give yours an id of its own.",
                known.source
            ),
            None => {}
        }
        if !catalog.rules.values().any(|e| e.category == rule.category) {
            f.hints.push(format!("No other rule looks at \"{}\". If that is a typing mistake, it never fires.", rule.category));
        }
        // Without this field in an event, the rule would never count it.
        let known = |field: &str| catalog.rules.values().any(|e| e.category == rule.category && e.text.contains(field));
        for field in rule.counted().filter(|field| !known(field)) {
            f.hints.push(format!("No other rule of this kind looks at \"{field}\". If that is a typing mistake, the rule never counts anything."));
        }
        Ok(())
    })();
    f.problem = result.err().map(|e| format!("{e:#}"));
    f
}

fn read_all(catalog: &Catalog, files: Vec<Upload>) -> Result<Vec<Finding>> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    for file in files {
        let name: String = file.name.chars().filter(|c| !c.is_control()).take(120).collect();
        let parts = split(&file.text);
        ensure!(found.len() + parts.len() <= MAX_AT_ONCE, "At most {MAX_AT_ONCE} rules at once.");
        for text in parts {
            let mut f = read(catalog, text, &name);
            if f.problem.is_none() && f.rule.as_ref().is_some_and(|r| !seen.insert(r.clone())) {
                f.problem = Some("Another rule in this upload has the same id.".into());
            }
            found.push(f);
        }
    }
    Ok(found)
}

// --- the portal's requests

#[derive(Deserialize)]
struct New {
    files: Vec<Upload>,
    /// Watching only, unless someone chooses otherwise: nobody knows yet how
    /// often a new rule fires.
    #[serde(default = "watch_only")]
    mode: Mode,
    #[serde(default)]
    note: String,
}

fn watch_only() -> Mode {
    Mode::Quiet
}

/// Reads an upload away from the other requests, as patterns take a while.
async fn findings(app: &App, files: Vec<Upload>) -> Result<Result<Vec<Finding>>> {
    let catalog = app.catalog();
    Ok(tokio::task::spawn_blocking(move || read_all(&catalog, files)).await?)
}

const NO_COLLECTION: &str =
    "This server leaves the rules to the machines. Start it with --rules to manage them here, then upload yours.";

async fn check(State(app): Shared, Json(new): Json<New>) -> Answer {
    if app.catalog().rules.is_empty() {
        return Ok(refuse(StatusCode::CONFLICT, NO_COLLECTION));
    }
    match findings(&app, new.files).await? {
        Ok(found) => ok(json!({ "rules": found })),
        Err(e) => Ok(refuse(StatusCode::BAD_REQUEST, &e.to_string())),
    }
}

async fn add(State(app): Shared, Json(new): Json<New>) -> Answer {
    if app.catalog().rules.is_empty() {
        return Ok(refuse(StatusCode::CONFLICT, NO_COLLECTION));
    }
    let found = match findings(&app, new.files).await? {
        Ok(found) => found,
        Err(e) => return Ok(refuse(StatusCode::BAD_REQUEST, &e.to_string())),
    };
    let known = app.store.own_rules()?;
    let (mut before, mut after) = (Vec::new(), Vec::new());
    for f in found {
        let (Some(rule), None) = (f.rule, f.problem) else { continue };
        let old = known.iter().find(|k| k.rule == rule);
        // A corrected rule stays as someone set it.
        let setting = old.map_or_else(
            || Setting { rule: rule.clone(), mode: Some(new.mode).filter(|m| *m != Mode::On), level: None },
            |k| k.setting.clone(),
        );
        let own = Own { rule, title: f.title, file: f.file, text: f.text, setting };
        if old.is_some_and(|k| k.text == own.text) {
            continue;
        }
        before.extend(old.cloned());
        after.push(own);
    }
    if after.is_empty() {
        return Ok(refuse(StatusCode::BAD_REQUEST, "There is no new rule in it that can be used."));
    }
    if known.len() + after.len() - before.len() > MAX_KEPT {
        return Ok(refuse(StatusCode::BAD_REQUEST, &format!("At most {MAX_KEPT} rules of your own fit.")));
    }
    let note: String = new.note.trim().chars().take(2_000).collect();
    app.store.change_own(&before, &after, &note)?;
    app.reload_rules()?;
    let ids: Vec<Value> = after.iter().map(|o| json!(o.rule)).collect();
    ok(json!({ "added": after.len() - before.len(), "replaced": before.len(), "rules": ids }))
}

#[derive(Deserialize)]
struct Note {
    #[serde(default)]
    note: String,
}

async fn remove(State(app): Shared, Path(id): Path<String>, Json(n): Json<Note>) -> Answer {
    let Some(own) = app.store.own_rules()?.into_iter().find(|o| o.rule == id) else {
        return Ok(refuse(StatusCode::NOT_FOUND, "You have uploaded no such rule."));
    };
    let note: String = n.note.trim().chars().take(2_000).collect();
    app.store.change_own(&[own], &[], &note)?;
    app.reload_rules()?;
    ok(json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::tests::small_catalog;

    const BODY: &str = "level: high\nlogsource: {category: process_creation}\ndetection: {s: {Image|endswith: '\\x.exe'}, condition: s}\n";

    fn upload(text: String) -> Vec<Finding> {
        read_all(&small_catalog(), vec![Upload { name: "a.yml".into(), text }]).unwrap()
    }

    #[test]
    fn a_file_with_several_rules_is_read() {
        let text = format!("\u{feff}title: One\n{BODY}---\n# only words\n---\ntitle: Two\nid: two\n{BODY}");
        let found = upload(text.clone());
        assert!(found.iter().all(|f| f.problem.is_none()), "{found:?}");
        let ids: Vec<_> = found.iter().map(|f| f.rule.clone().unwrap()).collect();
        assert!(ids[0].starts_with("own-") && ids[1] == "two");
        assert_eq!(upload(text)[0].rule.as_ref(), Some(&ids[0]), "the same text keeps its id");
    }

    #[test]
    fn unusable_rules_are_explained() {
        let problem = |text: String| upload(text)[0].problem.clone().unwrap();
        assert!(problem("title: [".into()).len() > 5);
        assert!(problem(format!("title: Mine\nid: live\n{BODY}")).contains("already"));
        assert!(problem(format!("title: Mine\nid: incident\n{BODY}")).contains("id"));
        assert!(problem(format!("title: Mine\nid: 'a b'\n{BODY}")).contains("id"));
        assert!(problem(format!("title: Mac\n{BODY}").replace("{category", "{product: macos, category")).contains("macos"));
        assert!(problem(format!("title: Long\n{BODY}#{}", "x".repeat(MAX_TEXT))).contains("longer"));
        let twice = upload(format!("title: A\nid: a\n{BODY}---\ntitle: B\nid: a\n{BODY}"));
        assert!(twice[0].problem.is_none() && twice[1].problem.is_some());
        assert_eq!(upload(format!("title: Bad\n{BODY}").replace("endswith", "nonsense"))[0].title, "Bad");
        let odd = upload(format!("title: A\n{BODY}").replace("process_creation", "proces_creation"));
        assert!(odd[0].problem.is_none() && odd[0].hints[0].contains("typing mistake"));
    }

    #[test]
    fn uploads_can_be_undone_until_something_else_changed() {
        let store = Store::in_memory();
        let own = |text: &str, mode: Option<Mode>| Own {
            rule: "mine".into(), title: "Mine".into(), file: "a.yml".into(), text: format!("title: Mine\nid: mine\n# {text}\n{BODY}"),
            setting: Setting { rule: "mine".into(), mode, level: None },
        };
        let (one, two) = (own("1", Some(Mode::Quiet)), own("2", Some(Mode::Off)));
        store.change_own(&[], std::slice::from_ref(&one), "first").unwrap();
        store.change_own(std::slice::from_ref(&one), std::slice::from_ref(&two), "second").unwrap();
        let changes = store.changes(None).unwrap();
        assert!(!store.undo(changes[1].id).unwrap(), "the first is no longer in force");
        assert!(store.undo(changes[0].id).unwrap());
        assert_eq!(store.own_rules().unwrap(), std::slice::from_ref(&one), "with what was decided about it");
        store.change_own(std::slice::from_ref(&one), &[], "gone").unwrap();
        assert!(store.own_rules().unwrap().is_empty() && store.settings().unwrap().iter().next().is_none());
        assert!(store.undo(store.changes(None).unwrap()[0].id).unwrap());
        assert_eq!(store.own_rules().unwrap(), [one]);
    }
}
