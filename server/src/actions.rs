//! What an analyst orders a machine to do, what came of it, and the process
//! trees that machines report with their alerts.

use crate::store::{now, Store};
use crate::web::{ok, refuse, Answer, App, Shared, STRANGER};
use anyhow::Result;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use rusqlite::{params, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

pub const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine INTEGER NOT NULL REFERENCES machines(id),
    alert INTEGER,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'waiting',
    created INTEGER NOT NULL,
    sent INTEGER,
    tries INTEGER NOT NULL DEFAULT 0,
    finished INTEGER,
    result TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS actions_by_machine ON actions (machine, state);
CREATE TABLE IF NOT EXISTS stories (
    machine INTEGER NOT NULL REFERENCES machines(id),
    tree TEXT NOT NULL,
    changed INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (machine, tree)
);
CREATE INDEX IF NOT EXISTS stories_by_age ON stories (changed);
";

/// How long a machine's question waits for an order. Less than its patience.
const WAIT: Duration = Duration::from_secs(20);
/// An order without an answer is sent again after this long, this often.
const AGAIN_MS: i64 = 3 * 60_000;
const MAX_TRIES: i64 = 3;
/// Stopping a program an hour later rarely makes sense, and may hit someone
/// who has long solved the problem. Isolation waits for the machine to return.
const EXPIRY_MS: i64 = 60 * 60_000;
const ISOLATION_EXPIRY_MS: i64 = 7 * 24 * 60 * 60_000;
const MAX_RESULT: usize = 64 * 1024;
const MAX_PATH: usize = 2_000;

/// Process trees kept in total, and processes in one of them.
const MAX_STORIES: i64 = 3_000;
const MAX_NODES: usize = 400;
const MAX_REPORTED: usize = 20;

#[derive(Debug, Serialize)]
pub struct Action {
    pub id: i64,
    pub machine_id: i64,
    pub machine: String,
    pub alert: Option<i64>,
    pub kind: String,
    pub target: Value,
    /// waiting, sent, done, failed, cancelled or expired
    pub state: String,
    pub created: i64,
    pub finished: Option<i64>,
    pub result: Value,
}

const COLUMNS: &str = "a.id, a.machine, m.name, a.alert, a.kind, a.target, a.state, a.created, a.finished, a.result
     FROM actions a JOIN machines m ON m.id = a.machine";

fn action(r: &Row) -> rusqlite::Result<Action> {
    let json = |i| r.get::<_, String>(i).map(|t| serde_json::from_str(&t).unwrap_or_default());
    Ok(Action {
        id: r.get(0)?,
        machine_id: r.get(1)?,
        machine: r.get(2)?,
        alert: r.get(3)?,
        kind: r.get(4)?,
        target: json(5)?,
        state: r.get(6)?,
        created: r.get(7)?,
        finished: r.get(8)?,
        result: json(9)?,
    })
}

impl Store {
    /// `None` if the machine is not enrolled any more.
    pub fn add_action(&self, machine: i64, alert: Option<i64>, kind: &str, target: &Value) -> Result<Option<i64>> {
        let db = self.db();
        let sql = "INSERT INTO actions (machine, alert, kind, target, created)
                   SELECT id, ?2, ?3, ?4, ?5 FROM machines WHERE id = ?1 AND key_hash IS NOT NULL";
        let added = db.execute(sql, params![machine, alert, kind, target.to_string(), now()])?;
        Ok((added > 0).then(|| db.last_insert_rowid()))
    }

    /// Orders this machine should carry out now, oldest first.
    fn hand_out(&self, machine: i64) -> Result<Vec<Value>> {
        let mut db = self.db();
        let tx = db.transaction()?;
        expire(&tx)?;
        let sql = "SELECT id, kind, target FROM actions
                   WHERE machine = ?1 AND (state = 'waiting' OR (state = 'sent' AND sent < ?2)) ORDER BY id LIMIT 20";
        let orders: Vec<(i64, String, String)> = tx
            .prepare(sql)?
            .query_map(params![machine, now() - AGAIN_MS], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, ..) in &orders {
            let sql = "UPDATE actions SET state = 'sent', sent = ?2, tries = tries + 1 WHERE id = ?1";
            tx.execute(sql, params![id, now()])?;
        }
        tx.commit()?;
        let order = |(id, kind, target): (i64, String, String)| {
            json!({ "id": id, "kind": kind, "target": serde_json::from_str::<Value>(&target).unwrap_or_default() })
        };
        Ok(orders.into_iter().map(order).collect())
    }

    /// Only the machine that got the order can answer it.
    fn finish(&self, machine: i64, id: i64, result: &Value) -> Result<bool> {
        let state = if result["ok"] == true { "done" } else { "failed" };
        let db = self.db();
        let sql = "UPDATE actions SET state = ?3, finished = ?4, result = ?5
                   WHERE id = ?1 AND machine = ?2 AND state IN ('sent', 'done', 'failed')";
        let known = db.execute(sql, params![id, machine, state, now(), result.to_string()])? > 0;
        // The machine's next status says so, too, but that takes a while.
        if let (true, Some(isolated)) = (known && state == "done", result["isolated"].as_bool()) {
            let sql = "UPDATE machines SET status = json_set(status, '$.isolated', json(?2)) WHERE id = ?1";
            db.execute(sql, params![machine, isolated.to_string()])?;
        }
        Ok(known)
    }

    fn cancel(&self, id: i64) -> Result<bool> {
        let sql = "UPDATE actions SET state = 'cancelled', finished = ?2 WHERE id = ?1 AND state = 'waiting'";
        Ok(self.db().execute(sql, params![id, now()])? > 0)
    }

    pub fn actions(&self, filter: &Which) -> Result<Vec<Action>> {
        let db = self.db();
        expire(&db)?;
        let sql = format!(
            "SELECT {COLUMNS} WHERE (?1 IS NULL OR a.machine = ?1) AND (?2 IS NULL OR a.id < ?2) ORDER BY a.id DESC LIMIT 200"
        );
        let mut query = db.prepare(&sql)?;
        let rows = query.query_map(params![filter.machine, filter.before], action)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Keeps what machines tell about process trees. A machine forgets
    /// processes some time after they ended, so what we know is added to, not
    /// replaced.
    pub fn keep_stories(&self, machine: i64, stories: &[Value]) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        for story in stories.iter().take(MAX_REPORTED) {
            let (Some(tree), Some(_)) = (story["tree"].as_str(), story["nodes"].as_array()) else { continue };
            if tree.len() > 64 {
                continue;
            }
            let sql = "SELECT body FROM stories WHERE machine = ?1 AND tree = ?2";
            let known: Option<String> = tx.query_row(sql, params![machine, tree], |r| r.get(0)).optional()?;
            let known = known.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
            tx.execute(
                "INSERT INTO stories VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT DO UPDATE SET changed = excluded.changed, body = excluded.body",
                params![machine, tree, now(), merge(known, story).to_string()],
            )?;
        }
        tx.execute(
            "DELETE FROM stories WHERE changed < (SELECT changed FROM stories ORDER BY changed DESC LIMIT 1 OFFSET ?1)",
            [MAX_STORIES],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn story(&self, machine: i64, tree: &str) -> Result<Value> {
        let sql = "SELECT body FROM stories WHERE machine = ?1 AND tree = ?2";
        let body: Option<String> = self.db().query_row(sql, params![machine, tree], |r| r.get(0)).optional()?;
        Ok(body.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default())
    }
}

fn expire(db: &rusqlite::Connection) -> Result<()> {
    let sql = "UPDATE actions SET state = 'expired', finished = ?1
               WHERE (state = 'waiting' AND created < CASE WHEN kind IN ('isolate', 'release') THEN ?2 ELSE ?3 END)
                  OR (state = 'sent' AND tries >= ?4 AND sent < ?5)";
    let now = now();
    db.execute(sql, params![now, now - ISOLATION_EXPIRY_MS, now - EXPIRY_MS, MAX_TRIES, now - AGAIN_MS])?;
    Ok(())
}

/// The new telling, and those processes that only the old one had.
fn merge(known: Value, story: &Value) -> Value {
    let mut nodes = story["nodes"].as_array().cloned().unwrap_or_default();
    nodes.truncate(MAX_NODES);
    let told: HashSet<String> = nodes.iter().filter_map(|n| n["key"].as_str().map(String::from)).collect();
    let old = known["nodes"].as_array().into_iter().flatten();
    let old = old.filter(|n| n["key"].as_str().is_some_and(|k| !told.contains(k)));
    let room = MAX_NODES - nodes.len();
    nodes.extend(old.take(room).cloned());
    json!({ "tree": story["tree"], "nodes": nodes, "hidden": story["hidden"].as_u64().unwrap_or(0) })
}

// --- machines

pub fn agent_routes() -> Router<Arc<App>> {
    Router::new().route("/v1/actions", get(orders)).route("/v1/actions/{id}", post(answer))
}

/// Answers as soon as there is an order, so that a click takes effect at once.
async fn orders(State(app): Shared, headers: HeaderMap) -> Answer {
    let Some(machine) = app.machine(&headers)? else {
        return Ok(refuse(StatusCode::UNAUTHORIZED, STRANGER));
    };
    let until = tokio::time::Instant::now() + WAIT;
    loop {
        // Before looking, so that an order given in between wakes us.
        let news = app.ordered.notified();
        tokio::pin!(news);
        news.as_mut().enable();
        let orders = app.store.hand_out(machine)?;
        if !orders.is_empty() || tokio::time::timeout_at(until, news).await.is_err() {
            return ok(json!({ "actions": orders }));
        }
    }
}

async fn answer(State(app): Shared, headers: HeaderMap, Path(id): Path<i64>, Json(result): Json<Value>) -> Answer {
    let Some(machine) = app.machine(&headers)? else {
        return Ok(refuse(StatusCode::UNAUTHORIZED, STRANGER));
    };
    if !result.is_object() || result.to_string().len() > MAX_RESULT {
        return Ok(refuse(StatusCode::PAYLOAD_TOO_LARGE, "The answer is too large."));
    }
    if app.store.finish(machine, id, &result)? {
        ok(json!({}))
    } else {
        Ok(refuse(StatusCode::NOT_FOUND, "There is no such order for this machine."))
    }
}

// --- people

pub fn routes() -> Router<Arc<App>> {
    Router::new().route("/api/actions", get(list).post(order)).route("/api/actions/{id}/cancel", post(cancel))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Which {
    pub machine: Option<i64>,
    pub before: Option<i64>,
}

async fn list(State(app): Shared, Query(which): Query<Which>) -> Answer {
    ok(json!(app.store.actions(&which)?))
}

#[derive(Deserialize)]
struct NewOrder {
    machine: i64,
    alert: Option<i64>,
    #[serde(flatten)]
    what: What,
}

/// Machines check all of this again. Naming every part here keeps anything
/// else from reaching them.
#[derive(Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "lowercase")]
enum What {
    Stop { pid: u32, image: String, seen: u64, #[serde(default)] children: bool },
    Quarantine { path: String },
    Restore { item: String },
    Fingerprint { path: String },
    Isolate {},
    Release {},
}

impl What {
    fn split(self) -> (&'static str, Value) {
        match self {
            What::Stop { pid, image, seen, children } => {
                ("stop", json!({ "pid": pid, "image": image, "seen": seen, "children": children }))
            }
            What::Quarantine { path } => ("quarantine", json!({ "path": path })),
            What::Restore { item } => ("restore", json!({ "item": item })),
            What::Fingerprint { path } => ("fingerprint", json!({ "path": path })),
            What::Isolate {} => ("isolate", json!({})),
            What::Release {} => ("release", json!({})),
        }
    }
}

/// `C:\folder\file`, and nothing that Windows would read differently.
fn is_plain_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() > 3
        && path.len() <= MAX_PATH
        && b[0].is_ascii_alphabetic()
        && &b[1..3] == b":\\"
        && !path[2..].contains([':', '/', '*', '?', '"', '<', '>', '|'])
        && !path.chars().any(char::is_control)
        && !path.split('\\').any(|part| part == ".." || part == ".")
}

async fn order(State(app): Shared, Json(o): Json<NewOrder>) -> Answer {
    let path = match &o.what {
        What::Stop { image: path, .. } | What::Quarantine { path } | What::Fingerprint { path } => Some(path),
        _ => None,
    };
    if path.is_some_and(|p| !is_plain_path(p)) {
        return Ok(refuse(StatusCode::BAD_REQUEST, "That works only with a full path on a drive, such as C:\\folder\\file.exe."));
    }
    let (kind, target) = o.what.split();
    match app.store.add_action(o.machine, o.alert, kind, &target)? {
        Some(id) => {
            app.ordered.notify_waiters();
            ok(json!({ "id": id }))
        }
        None => Ok(refuse(StatusCode::NOT_FOUND, "This machine is not connected to this server any more.")),
    }
}

async fn cancel(State(app): Shared, Path(id): Path<i64>) -> Answer {
    if app.store.cancel(id)? {
        ok(json!({}))
    } else {
        Ok(refuse(StatusCode::CONFLICT, "Too late: the machine has it already."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine(s: &Store, name: &str) -> i64 {
        let key = s.enroll(&s.new_enrollment().unwrap(), name).unwrap().unwrap();
        s.machine_by_key(&key).unwrap().unwrap()
    }

    #[test]
    fn an_order_reaches_its_machine_once_and_is_answered() {
        let s = Store::in_memory();
        let (a, b) = (machine(&s, "a"), machine(&s, "b"));
        let id = s.add_action(a, None, "isolate", &json!({})).unwrap().unwrap();
        assert!(s.hand_out(b).unwrap().is_empty());
        assert!(!s.finish(a, id, &json!({ "ok": true })).unwrap(), "not sent yet");
        assert_eq!(s.hand_out(a).unwrap()[0]["kind"], "isolate");
        assert!(s.hand_out(a).unwrap().is_empty(), "once");
        assert!(!s.cancel(id).unwrap(), "too late");
        assert!(!s.finish(b, id, &json!({ "ok": true })).unwrap(), "not its order");
        assert!(s.finish(a, id, &json!({ "ok": true, "isolated": true })).unwrap());
        assert_eq!(s.actions(&Which::default()).unwrap()[0].state, "done");
        // A sensor that has just started has no status to report yet.
        s.report(a, "x", &mut [], &Value::Null, &Default::default()).unwrap();
        let machines = s.machines().unwrap();
        assert_eq!(machines.iter().find(|m| m.id == a).unwrap().status["isolated"], true);
        s.remove_machine(a).unwrap();
        assert_eq!(s.add_action(a, None, "release", &json!({})).unwrap(), None);
    }

    #[test]
    fn old_orders_expire_but_isolation_waits_longer() {
        let s = Store::in_memory();
        let m = machine(&s, "a");
        for kind in ["stop", "isolate"] {
            s.add_action(m, None, kind, &json!({})).unwrap();
        }
        s.db().execute("UPDATE actions SET created = created - ?1", [2 * EXPIRY_MS]).unwrap();
        let kinds: Vec<_> = s.hand_out(m).unwrap().iter().map(|o| o["kind"].clone()).collect();
        assert_eq!(kinds, ["isolate"]);
        for tries in 1..=MAX_TRIES {
            s.db().execute("UPDATE actions SET sent = sent - ?1", [2 * AGAIN_MS]).unwrap();
            assert_eq!(s.hand_out(m).unwrap().len(), usize::from(tries < MAX_TRIES), "try {tries}");
        }
        assert!(s.actions(&Which::default()).unwrap().iter().all(|a| a.state == "expired"));
    }

    #[test]
    fn a_process_tree_grows_and_forgets_nothing() {
        let s = Store::in_memory();
        let m = machine(&s, "a");
        let tell = |nodes: Value| s.keep_stories(m, &[json!({ "tree": "1-1", "nodes": nodes, "hidden": 0 })]).unwrap();
        tell(json!([{ "key": "1-1", "end": null }, { "key": "2-2" }]));
        tell(json!([{ "key": "1-1", "end": 9 }, { "key": "3-3" }]));
        let story = s.story(m, "1-1").unwrap();
        let keys: Vec<_> = story["nodes"].as_array().unwrap().iter().map(|n| n["key"].clone()).collect();
        assert_eq!(keys, ["1-1", "3-3", "2-2"]);
        assert_eq!(story["nodes"][0]["end"], 9);
        assert!(s.story(m, "9-9").unwrap().is_null());
    }

    #[test]
    fn only_plain_paths_are_accepted() {
        assert!(is_plain_path(r"C:\Users\a b\x.exe"));
        for bad in ["", "x.exe", r"\\server\share\x", r"C:\a\..\b", r"C:\a:stream", r"\\.\C:\a", "C:/a/b", "C:\\"] {
            assert!(!is_plain_path(bad), "{bad}");
        }
    }
}
