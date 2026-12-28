//! What an analyst orders a machine to do, what came of it, and the process
//! trees that machines report with their alerts.

use crate::store::{now, Store};
use crate::web::{ok, refuse, Answer, App, Shared, STRANGER};
use anyhow::Result;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use edr::orders::{is_plain_path, Command};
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
/// Someone sits in front of the page and waits for the answer.
const COMMAND_EXPIRY_MS: i64 = 2 * 60_000;
/// How long a machine lets itself be stopped after a click. Enough to update
/// or uninstall it.
const OPEN_MS: i64 = 15 * 60_000;
const MAX_RESULT: usize = 64 * 1024;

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
                   WHERE machine = ?1 AND (state = 'waiting' OR (state = 'sent' AND sent < ?2 AND kind != 'command'))
                   ORDER BY id LIMIT 20";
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
        // What a command said can be long, and this list is fetched often.
        let columns = COLUMNS.replace("a.result", "json_remove(a.result, '$.output')");
        let sql = format!(
            "SELECT {columns} WHERE (?1 IS NULL OR a.machine = ?1) AND (?2 IS NULL OR a.id < ?2) ORDER BY a.id DESC LIMIT 200"
        );
        let mut query = db.prepare(&sql)?;
        let rows = query.query_map(params![filter.machine, filter.before], action)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn action(&self, id: i64) -> Result<Option<Action>> {
        let sql = format!("SELECT {COLUMNS} WHERE a.id = ?1");
        Ok(self.db().query_row(&sql, [id], action).optional()?)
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
    // A command may have done something already, so it is never sent again.
    let sql = "UPDATE actions SET state = 'expired', finished = ?1
               WHERE (state = 'waiting' AND created < CASE
                        WHEN kind IN ('isolate', 'release') THEN ?2 WHEN kind = 'command' THEN ?6 ELSE ?3 END)
                  OR (state = 'sent' AND (tries >= ?4 OR kind = 'command') AND sent < ?5)";
    let now = now();
    let (long, short, command) = (now - ISOLATION_EXPIRY_MS, now - EXPIRY_MS, now - COMMAND_EXPIRY_MS);
    db.execute(sql, params![now, long, short, MAX_TRIES, now - AGAIN_MS, command])?;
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
    Router::new().route("/v1/actions", get(orders)).route("/v1/actions/{id}", post(answer)).route("/v1/guard", get(may_stop))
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

/// Whether the services on this machine may be stopped now. They ask us and
/// not the machine, because on the machine anyone in control could say so.
async fn may_stop(State(app): Shared, headers: HeaderMap) -> Answer {
    match app.machine(&headers)? {
        Some(machine) => ok(json!({ "open_ms": app.store.open_for(machine)? })),
        None => Ok(refuse(StatusCode::UNAUTHORIZED, STRANGER)),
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
    Router::new().route("/api/actions", get(list).post(order)).route("/api/actions/{id}", get(one)).route("/api/actions/{id}/cancel", post(cancel))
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

async fn one(State(app): Shared, Path(id): Path<i64>) -> Answer {
    match app.store.action(id)? {
        Some(action) => ok(json!(action)),
        None => Ok(refuse(StatusCode::NOT_FOUND, "There is no such order.")),
    }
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
    Freeze { pid: u32, image: String, seen: u64, #[serde(default)] children: bool },
    Thaw { processes: Vec<Frozen> },
    Block { path: String },
    Unblock { sha256: String },
    Command { line: String },
    Quarantine { path: String },
    Restore { item: String },
    Fingerprint { path: String },
    Isolate {},
    Release {},
    /// Lets the machine's services be stopped for a while, or not any more.
    Unlock {},
    Lock {},
}

/// As the machine named it when it froze the process.
#[derive(Deserialize, Serialize)]
struct Frozen {
    pid: u32,
    image: String,
    created: u64,
}

impl What {
    /// Why this machine cannot do it, as far as we can tell.
    fn problem(&self, status: &Value) -> Option<String> {
        match self {
            What::Unlock {} | What::Lock {} if !status["guard"].is_object() => {
                Some("That machine has no guard. Anyone with administrator rights there can stop PIDboss.".into())
            }
            What::Block { .. } | What::Unblock { .. } if !status["kernel"].is_object() => {
                Some("That machine runs in user mode. Blocking programs needs kernel mode.".into())
            }
            What::Command { line } => match Command::parse(line) {
                Ok(Command::Run(_)) if status["remote_run"] != true => Some(
                    "\"run\" is not allowed on this machine. Its administrator can allow it there with: edr remote allow".into(),
                ),
                _ => None,
            },
            _ => None,
        }
    }

    fn split(self) -> (&'static str, Value) {
        match self {
            What::Stop { pid, image, seen, children } => {
                ("stop", json!({ "pid": pid, "image": image, "seen": seen, "children": children }))
            }
            What::Freeze { pid, image, seen, children } => {
                ("freeze", json!({ "pid": pid, "image": image, "seen": seen, "children": children }))
            }
            What::Thaw { processes } => ("thaw", json!({ "processes": processes })),
            What::Block { path } => ("block", json!({ "path": path })),
            What::Unblock { sha256 } => ("unblock", json!({ "sha256": sha256 })),
            What::Command { line } => ("command", json!({ "line": line.trim() })),
            What::Quarantine { path } => ("quarantine", json!({ "path": path })),
            What::Restore { item } => ("restore", json!({ "item": item })),
            What::Fingerprint { path } => ("fingerprint", json!({ "path": path })),
            What::Isolate {} => ("isolate", json!({})),
            What::Release {} => ("release", json!({})),
            What::Unlock {} => ("unlock", json!({})),
            What::Lock {} => ("lock", json!({})),
        }
    }
}

async fn order(State(app): Shared, Json(o): Json<NewOrder>) -> Answer {
    let path = match &o.what {
        What::Stop { image: path, .. }
        | What::Freeze { image: path, .. }
        | What::Quarantine { path }
        | What::Block { path }
        | What::Fingerprint { path } => Some(path),
        _ => None,
    };
    if path.is_some_and(|p| !is_plain_path(p)) {
        return Ok(refuse(StatusCode::BAD_REQUEST, "That works only with a full path on a drive, such as C:\\folder\\file.exe."));
    }
    if let What::Command { line } = &o.what {
        if let Err(e) = Command::parse(line) {
            return Ok(refuse(StatusCode::BAD_REQUEST, &e.to_string()));
        }
    }
    let machine = app.store.machines()?.into_iter().find(|m| m.id == o.machine);
    if let Some(problem) = machine.and_then(|m| o.what.problem(&m.status)) {
        return Ok(refuse(StatusCode::CONFLICT, &problem));
    }
    let (kind, target) = o.what.split();
    match app.store.add_action(o.machine, o.alert, kind, &target)? {
        Some(id) => {
            match kind {
                "unlock" => app.store.open_until(o.machine, now() + OPEN_MS)?,
                "lock" => app.store.open_until(o.machine, 0)?,
                _ => {}
            }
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
    fn a_machine_can_be_stopped_only_for_a_while() {
        let s = Store::in_memory();
        let (a, b) = (machine(&s, "a"), machine(&s, "b"));
        assert_eq!(s.open_for(a).unwrap(), 0);
        s.open_until(a, now() + OPEN_MS).unwrap();
        assert!((OPEN_MS - 5_000..=OPEN_MS).contains(&s.open_for(a).unwrap()));
        assert_eq!(s.open_for(b).unwrap(), 0, "only that one");
        s.open_until(a, now() - 1).unwrap();
        assert_eq!(s.open_for(a).unwrap(), 0);
    }

    #[test]
    fn a_guard_that_reports_does_not_make_the_sensor_look_alive() {
        let s = Store::in_memory();
        let m = machine(&s, "a");
        s.report(m, "1", &mut [], &json!({ "rules": 5 }), &Default::default()).unwrap();
        s.db().execute("UPDATE machines SET last_seen = 7", []).unwrap();
        let mut alerts = [json!({ "kind": "behavior", "rule_id": "sensor-tampering", "level": "high", "title": "x" })];
        s.report_from_guard(m, "g1", &mut alerts, &Default::default()).unwrap();
        s.report_from_guard(m, "g1", &mut alerts, &Default::default()).unwrap();
        let there = &s.machines().unwrap()[0];
        assert_eq!((there.last_seen, there.open), (7, 1), "and a repeat counts once");
        assert_eq!(there.status["rules"], 5);
        assert!(there.guard_seen > 7);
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
    fn a_command_is_never_sent_twice() {
        let s = Store::in_memory();
        let m = machine(&s, "a");
        s.add_action(m, None, "command", &json!({ "line": "ps" })).unwrap();
        assert_eq!(s.hand_out(m).unwrap().len(), 1);
        s.db().execute("UPDATE actions SET sent = sent - ?1", [2 * AGAIN_MS]).unwrap();
        assert!(s.hand_out(m).unwrap().is_empty());
        assert_eq!(s.actions(&Which::default()).unwrap()[0].state, "expired");
        s.add_action(m, None, "command", &json!({ "line": "ps" })).unwrap();
        s.db().execute("UPDATE actions SET created = created - ?1", [2 * COMMAND_EXPIRY_MS]).unwrap();
        assert!(s.hand_out(m).unwrap().is_empty(), "nobody waits for it any more");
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
}
