//! The portal's rule management: which rules run, exceptions, history.

use crate::attack;
use crate::rules::{describe, suggestions, Change, Known, Setting, WINDOW_MS};
use crate::store::{now, Machine};
use crate::web::{ok, refuse, Answer, App, Shared};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use edr::policy::{Condition, Exception, Mode};
use edr::sigma::Level;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

const MAX_NOTE: usize = 2_000;
const DAY_MS: i64 = 24 * 60 * 60 * 1_000;

pub fn routes() -> Router<Arc<App>> {
    Router::new()
        .route("/api/rules", get(list).post(change))
        .route("/api/rules/{id}", get(detail))
        .route("/api/attack", get(|| async { ok(attack::matrix()) }))
        .route("/api/exceptions", get(exceptions).post(add_exception))
        .route("/api/exceptions/preview", post(preview))
        .route("/api/exceptions/{id}/remove", post(remove_exception))
        .route("/api/dismissed", get(dismissed))
        .route("/api/suggestions", get(suggest))
        .route("/api/changes", get(changes))
        .route("/api/changes/{id}/undo", post(undo))
}

fn short(note: &str) -> String {
    note.trim().chars().take(MAX_NOTE).collect()
}

/// Every rule in brief, with how often it fired lately.
async fn list(State(app): Shared) -> Answer {
    let settings = app.store.settings()?;
    let mut counts: BTreeMap<&str, BTreeMap<&str, i64>> = BTreeMap::new();
    let groups = app.store.groups(now() - WINDOW_MS)?;
    for g in &groups {
        *counts.entry(&g.rule).or_default().entry(&g.state).or_default() += g.count;
    }
    let mut exceptions: BTreeMap<String, i64> = BTreeMap::new();
    for rule in app.store.exceptions()?.into_iter().filter_map(|k| k.exception.rule) {
        *exceptions.entry(rule).or_default() += 1;
    }
    // A rule whose data no machine records can never fire.
    let machines = app.store.machines()?;
    let blind: Vec<&Vec<Value>> = machines.iter().filter_map(|m| m.status["blind"].as_array()).collect();
    let starved = |m: &Machine, id: &str| m.status["starved"].as_array().is_some_and(|s| s.iter().any(|r| r == id));
    let unseen = |id: &str, category: &str| {
        !blind.is_empty()
            && machines.iter().all(|m| {
                let blind = m.status["blind"].as_array();
                blind.is_none_or(|b| b.iter().any(|c| c == category)) || starved(m, id)
            })
    };
    let catalog = app.catalog();
    let rules: Vec<Value> = catalog
        .rules
        .iter()
        .map(|(id, entry)| {
            let set = settings.get(id);
            let mut rule = json!(**entry);
            rule["id"] = json!(id);
            rule["mode"] = json!(set.mode.unwrap_or(entry.default));
            rule["chosen_level"] = json!(set.level);
            rule["counts"] = json!(counts.get(id.as_str()));
            rule["exceptions"] = json!(exceptions.get(id));
            rule["unseen"] = json!(unseen(id, &entry.category));
            rule["techniques"] = json!(attack::techniques(id, entry).0);
            rule
        })
        .collect();
    ok(json!({ "rules": rules, "days": WINDOW_MS / DAY_MS }))
}

/// A change with only some of the rules it affects, if it affects many, and
/// with what the page needs to describe them. With `only`, a change that is
/// not about that rule is `None`.
fn brief(app: &App, change: Change, only: Option<&str>) -> Option<Value> {
    const NAMED: usize = 20;
    let about = |s: &Value| only.is_none_or(|id| s["rule"] == id);
    let size = |side: &Value| side.as_array().map(|list| list.iter().filter(|s| about(s)).count());
    // After a removal, only the side before it says what this was about.
    let count = size(&change.after).max(size(&change.before));
    let slim = |s: &Value| {
        let mut s = s.clone();
        s.as_object_mut().map(|s| s.remove("text"));
        s
    };
    let part = |side: &Value| match side {
        Value::Array(list) => Value::Array(list.iter().filter(|s| about(s)).take(NAMED).map(slim).collect()),
        one => one.clone(),
    };
    let catalog = app.catalog();
    let (before, after) = (part(&change.before), part(&change.after));
    let relevant = count.map_or_else(|| about(&before) || about(&after), |n| n > 0);
    let mut rules = BTreeMap::new();
    for side in [&before, &after] {
        let one = side.get("rule").into_iter();
        let many = side.as_array().into_iter().flatten().filter_map(|s| s.get("rule"));
        for id in one.chain(many).filter_map(Value::as_str) {
            let entry = catalog.rules.get(id);
            let mode = entry.map(|e| e.default);
            let about = json!({ "title": catalog.title(id), "mode": mode, "level": entry.map(|e| e.level) });
            rules.insert(id.to_string(), about);
        }
    }
    relevant.then(|| {
        json!({
            "id": change.id, "ts": change.ts, "kind": change.kind, "note": change.note,
            "before": before, "after": after, "count": count, "rules": rules,
        })
    })
}

async fn detail(State(app): Shared, Path(id): Path<String>) -> Answer {
    let catalog = app.catalog();
    let Some(entry) = catalog.rules.get(&id) else {
        return Ok(refuse(StatusCode::NOT_FOUND, "There is no such rule."));
    };
    let set = app.store.settings()?.get(&id);
    let mut rule = json!(**entry);
    let about = describe(&entry.text);
    for (name, value) in about.as_object().into_iter().flatten() {
        rule[name] = value.clone();
    }
    let changes: Vec<_> =
        app.store.changes(None)?.into_iter().filter_map(|c| brief(&app, c, Some(&id))).take(20).collect();
    let exceptions: Vec<_> =
        app.store.exceptions()?.into_iter().filter(|k| k.exception.rule.as_deref().is_none_or(|r| r == id)).collect();
    let groups: Vec<_> = app.store.groups(now() - WINDOW_MS)?.into_iter().filter(|g| g.rule == id).collect();
    let (techniques, placed) = attack::techniques(&id, entry);
    let delivered: Vec<_> = catalog.harmless.iter().filter(|h| h.rule == id).collect();
    for (name, value) in [
        ("id", json!(id)),
        ("text", json!(entry.text)),
        ("mode", json!(set.mode.unwrap_or(entry.default))),
        ("chosen_level", json!(set.level)),
        ("changes", json!(changes)),
        ("exceptions", json!(exceptions)),
        ("delivered_exceptions", json!(delivered)),
        ("groups", json!(groups)),
        ("techniques", json!(techniques)),
        ("placed", json!(placed)),
    ] {
        rule[name] = value;
    }
    ok(rule)
}

#[derive(Deserialize)]
struct Decision {
    rules: Vec<String>,
    /// Missing: leave as it is.
    mode: Option<Mode>,
    /// Missing: leave as it is. Null: back to the author's level.
    #[serde(default, deserialize_with = "given")]
    level: Option<Option<Level>>,
    note: String,
}

/// Tells an explicit null from a missing field.
fn given<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<Level>>, D::Error> {
    Option::deserialize(d).map(Some)
}

async fn change(State(app): Shared, Json(d): Json<Decision>) -> Answer {
    let settings = app.store.settings()?;
    let catalog = app.catalog();
    let mut after = Vec::new();
    for id in &d.rules {
        let Some(entry) = catalog.rules.get(id) else {
            return Ok(refuse(StatusCode::NOT_FOUND, "There is no such rule."));
        };
        let mut set: Setting = settings.get(id);
        if let Some(mode) = d.mode {
            set.mode = Some(mode).filter(|m| *m != entry.default);
        }
        if let Some(level) = d.level {
            set.level = level.filter(|l| *l != entry.level);
        }
        after.push(set);
    }
    app.store.change_rules(&after, &short(&d.note))?;
    app.forget_bundle();
    ok(json!({}))
}

#[derive(Deserialize)]
struct NewException {
    rule: Option<String>,
    machine: Option<i64>,
    when: Vec<Condition>,
    #[serde(default)]
    reason: String,
    /// Ends by itself after this many days.
    days: Option<i64>,
    /// Also close the open alerts that it covers.
    #[serde(default)]
    close: bool,
    /// The number of the exception that this one replaces.
    replaces: Option<i64>,
    /// End when the replaced one would have.
    #[serde(default)]
    same_end: bool,
}

impl NewException {
    fn known(self) -> Known {
        Known {
            exception: Exception { id: 0, rule: self.rule, when: self.when },
            machine: self.machine,
            reason: short(&self.reason),
            created: now(),
            expires: self.days.map(|d| now() + d.clamp(1, 3_650) * DAY_MS),
            hits: 0,
            last_hit: None,
        }
    }
}

/// Shows what an exception would have hidden, before anyone relies on it.
async fn preview(State(app): Shared, Json(e): Json<NewException>) -> Answer {
    let known = e.known();
    if let Err(problem) = known.exception.check() {
        return Ok(refuse(StatusCode::BAD_REQUEST, &problem.to_string()));
    }
    let covered = app.store.covered(&known)?;
    let mut counts = BTreeMap::new();
    for (_, alert) in &covered {
        *counts.entry(alert["state"].as_str().unwrap_or("").to_string()).or_insert(0) += 1;
    }
    // One example for alerts that look alike.
    let mut kinds: BTreeMap<String, (i64, &Value)> = BTreeMap::new();
    for (_, alert) in &covered {
        let kind = json!([alert["state"], alert["title"], alert["image"]]).to_string();
        kinds.entry(kind).or_insert((0, alert)).0 += 1;
    }
    let mut examples: Vec<Value> = kinds
        .into_values()
        .map(|(count, alert)| {
            let mut example = alert.clone();
            example["count"] = json!(count);
            example
        })
        .collect();
    // The ones somebody took seriously matter most, then the frequent ones.
    examples.sort_by_key(|a| (a["state"] != "resolved", -a["count"].as_i64().unwrap_or(0)));
    examples.truncate(8);
    ok(json!({ "counts": counts, "examples": examples, "risks": known.exception.risks() }))
}

async fn add_exception(State(app): Shared, Json(e): Json<NewException>) -> Answer {
    let close = e.close;
    let instead = match e.replaces {
        None => None,
        Some(id) => match app.store.exception(id)? {
            Some(old) => Some(old),
            None => return Ok(refuse(StatusCode::NOT_FOUND, "The exception you are changing is gone.")),
        },
    };
    let same_end = e.same_end;
    let mut known = e.known();
    if let (Some(old), true) = (&instead, same_end) {
        known.expires = old.expires;
    }
    if let Err(problem) = known.exception.check() {
        return Ok(refuse(StatusCode::BAD_REQUEST, &problem.to_string()));
    }
    if known.reason.is_empty() {
        return Ok(refuse(StatusCode::BAD_REQUEST, "Say why this is harmless, for whoever reads it later."));
    }
    if known.exception.rule.as_deref().is_some_and(|r| r == "incident") {
        let message = "Incidents add up other alerts. Make the exception for one of those.";
        return Ok(refuse(StatusCode::BAD_REQUEST, message));
    }
    let (id, closed) = app.store.add_exception(known, instead, close)?;
    ok(json!({ "id": id, "closed": closed }))
}

async fn exceptions(State(app): Shared) -> Answer {
    let catalog = app.catalog();
    let with_risks = |k: Known| {
        let mut e = json!(k);
        e["risks"] = json!(k.exception.risks());
        e["title"] = json!(k.exception.rule.as_deref().map(|r| catalog.title(r)));
        e["expired"] = json!(k.expired());
        e
    };
    let own: Vec<Value> = app.store.exceptions()?.into_iter().map(with_risks).collect();
    let delivered: Vec<Value> = catalog
        .harmless
        .iter()
        .map(|h| json!({ "rule": h.rule, "title": catalog.title(&h.rule), "reason": h.reason, "when": h.when }))
        .collect();
    ok(json!({ "own": own, "delivered": delivered }))
}

#[derive(Deserialize)]
struct Note {
    #[serde(default)]
    note: String,
}

async fn remove_exception(State(app): Shared, Path(id): Path<i64>, Json(n): Json<Note>) -> Answer {
    if app.store.remove_exception(id, &short(&n.note))? {
        ok(json!({}))
    } else {
        Ok(refuse(StatusCode::NOT_FOUND, "There is no such exception."))
    }
}

/// Alerts that were called false alarms, by rule and program.
async fn dismissed(State(app): Shared) -> Answer {
    let groups = app.store.groups(0)?;
    let exceptions = app.store.exceptions()?;
    let real = |rule: &str| groups.iter().filter(|g| g.state == "resolved" && g.rule == rule).map(|g| g.count).sum::<i64>();
    let list: Vec<Value> = groups
        .iter()
        .filter(|g| g.state == "false_alarm")
        .map(|g| {
            let mut group = json!(g);
            group["title"] = json!(app.catalog().title(&g.rule));
            group["real"] = json!(real(&g.rule));
            group["covered"] = json!(g.covered(&exceptions));
            group
        })
        .collect();
    ok(json!(list))
}

async fn suggest(State(app): Shared) -> Answer {
    ok(json!(suggestions(&app.catalog(), &app.store)?))
}

#[derive(Deserialize)]
struct Before {
    before: Option<i64>,
}

async fn changes(State(app): Shared, Query(q): Query<Before>) -> Answer {
    let changes = app.store.changes(q.before)?;
    ok(changes.into_iter().filter_map(|c| brief(&app, c, None)).collect())
}

async fn undo(State(app): Shared, Path(id): Path<i64>) -> Answer {
    let done = app.store.undo(id)?;
    app.reload_rules()?;
    if done {
        ok(json!({}))
    } else {
        Ok(refuse(StatusCode::CONFLICT, "This was undone or replaced already."))
    }
}
