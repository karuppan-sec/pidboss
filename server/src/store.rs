//! Everything the server remembers, in one SQLite file.

use anyhow::{Context, Result};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use edr::policy::Tuning;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ENROLL_MS: i64 = 60 * 60 * 1_000;
const SESSION_MS: i64 = 12 * 60 * 60 * 1_000;
const PAGE: i64 = 200;

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS enrollments (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS machines (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    key_hash TEXT UNIQUE,
    enrolled INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    machine INTEGER NOT NULL REFERENCES machines(id),
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,
    level INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    tree TEXT,
    state TEXT NOT NULL DEFAULT 'open',
    note TEXT NOT NULL DEFAULT '',
    changed INTEGER,
    batch TEXT NOT NULL,
    UNIQUE (machine, batch)
);
CREATE INDEX IF NOT EXISTS alerts_by_state ON alerts (state, id);
CREATE INDEX IF NOT EXISTS alerts_by_tree ON alerts (machine, tree);
";

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// 256 random bits as text, for keys, tokens and session cookies.
pub fn secret() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the system provides random numbers");
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const RULE_COLUMNS: &str = "
ALTER TABLE alerts ADD COLUMN rule TEXT NOT NULL DEFAULT '';
ALTER TABLE alerts ADD COLUMN program TEXT NOT NULL DEFAULT '';
UPDATE alerts SET rule = coalesce(json_extract(body, '$.rule_id'), ''),
                  program = coalesce(json_extract(body, '$.image'), '');
CREATE INDEX alerts_by_rule ON alerts (rule, state, id);
";

/// When a machine's guard last reported, and until when its services may be
/// stopped.
const GUARD_COLUMNS: &str = "
ALTER TABLE machines ADD COLUMN guard_seen INTEGER NOT NULL DEFAULT 0;
ALTER TABLE machines ADD COLUMN open_until INTEGER NOT NULL DEFAULT 0;
";

/// Matches kept of each rule on trial.
const MAX_QUIET: i64 = 200;

/// Secrets are stored only as hashes, so a copy of the database opens nothing.
/// A fast hash is enough because they are long and random.
pub fn hash(secret: &str) -> String {
    hex(&Sha256::digest(secret.as_bytes()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Open,
    Resolved,
    FalseAlarm,
    /// Recorded by a rule on trial. Nobody has to look at it.
    Quiet,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Open => "open",
            State::Resolved => "resolved",
            State::FalseAlarm => "false_alarm",
            State::Quiet => "quiet",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Machine {
    pub id: i64,
    pub name: String,
    pub enrolled: i64,
    pub last_seen: i64,
    pub status: Value,
    pub open: i64,
    /// When its guard last reported, or 0.
    pub guard_seen: i64,
    /// Until when it lets itself be stopped.
    pub open_until: i64,
}

#[derive(Debug, Serialize)]
pub struct Alert {
    pub id: i64,
    pub machine_id: i64,
    pub machine: String,
    pub ts: i64,
    pub state: String,
    pub note: String,
    /// The alert as the agent sent it.
    pub body: Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Filter {
    pub state: Option<State>,
    pub kind: Option<String>,
    /// Lowest level to show, from 0 (informational) to 4 (critical).
    pub level: Option<i64>,
    pub machine: Option<i64>,
    /// The process tree, as the agent named it.
    pub tree: Option<String>,
    pub search: Option<String>,
    pub rule: Option<String>,
    pub program: Option<String>,
    /// Only alerts older than this one, for the next page.
    pub before: Option<i64>,
    /// This one alone.
    pub id: Option<i64>,
}

fn level(alert: &Value) -> i64 {
    match alert["level"].as_str() {
        Some("critical") => 4,
        Some("high") => 3,
        Some("medium") => 2,
        Some("low") => 1,
        _ => 0,
    }
}

pub struct Store(Mutex<Connection>);

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let db = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Store::with(db)
    }

    #[cfg(test)]
    pub fn in_memory() -> Store {
        Store::with(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn with(db: Connection) -> Result<Store> {
        db.execute_batch(SCHEMA).context("preparing the database")?;
        db.execute_batch(crate::rules::SCHEMA).context("preparing the database")?;
        db.execute_batch(crate::actions::SCHEMA).context("preparing the database")?;
        db.execute_batch(crate::own::SCHEMA).context("preparing the database")?;
        // Databases from before rules could be managed lack these.
        for (table, column, change) in [("alerts", "rule", RULE_COLUMNS), ("machines", "open_until", GUARD_COLUMNS)] {
            let sql = "SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2";
            if db.query_row(sql, [table, column], |_| Ok(())).optional()?.is_none() {
                db.execute_batch(&format!("BEGIN; {change} COMMIT;")).context("extending the database")?;
            }
        }
        Ok(Store(Mutex::new(db)))
    }

    pub fn db(&self) -> MutexGuard<'_, Connection> {
        // A panic elsewhere cannot leave SQLite itself half-written.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    // --- the portal's password and sessions

    pub fn has_password(&self) -> Result<bool> {
        let sql = "SELECT 1 FROM settings WHERE name = 'password'";
        Ok(self.db().query_row(sql, [], |_| Ok(())).optional()?.is_some())
    }

    pub fn set_password(&self, password: &str) -> Result<()> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).expect("the system provides random numbers");
        let salt = SaltString::encode_b64(&salt).map_err(|e| anyhow::anyhow!("{e}"))?;
        let hashed = Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .to_string();
        let db = self.db();
        db.execute("INSERT OR REPLACE INTO settings VALUES ('password', ?1)", [hashed])?;
        db.execute("DELETE FROM sessions", [])?;
        Ok(())
    }

    pub fn check_password(&self, password: &str) -> Result<bool> {
        let sql = "SELECT value FROM settings WHERE name = 'password'";
        let stored: Option<String> = self.db().query_row(sql, [], |r| r.get(0)).optional()?;
        // The lock is released here: checking is slow on purpose.
        Ok(stored.is_some_and(|stored| {
            PasswordHash::new(&stored)
                .is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
        }))
    }

    pub fn start_session(&self) -> Result<String> {
        let token = secret();
        let db = self.db();
        db.execute("DELETE FROM sessions WHERE expires < ?1", [now()])?;
        db.execute("INSERT INTO sessions VALUES (?1, ?2)", params![hash(&token), now() + SESSION_MS])?;
        Ok(token)
    }

    pub fn session_valid(&self, token: &str) -> Result<bool> {
        let sql = "SELECT 1 FROM sessions WHERE hash = ?1 AND expires > ?2";
        let found = self.db().query_row(sql, params![hash(token), now()], |_| Ok(())).optional()?;
        Ok(found.is_some())
    }

    pub fn end_session(&self, token: &str) -> Result<()> {
        self.db().execute("DELETE FROM sessions WHERE hash = ?1", [hash(token)])?;
        Ok(())
    }

    // --- machines

    /// A token that lets one machine join within the next hour.
    pub fn new_enrollment(&self) -> Result<String> {
        let token = secret();
        let db = self.db();
        db.execute("DELETE FROM enrollments WHERE expires < ?1", [now()])?;
        db.execute("INSERT INTO enrollments VALUES (?1, ?2)", params![hash(&token), now() + ENROLL_MS])?;
        Ok(token)
    }

    /// Uses up an enrollment token. Returns the machine's key.
    pub fn enroll(&self, token: &str, name: &str) -> Result<Option<String>> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let sql = "DELETE FROM enrollments WHERE hash = ?1 AND expires > ?2";
        if tx.execute(sql, params![hash(token), now()])? == 0 {
            return Ok(None);
        }
        let key = secret();
        tx.execute(
            "INSERT INTO machines (name, key_hash, enrolled, last_seen) VALUES (?1, ?2, ?3, ?3)",
            params![name, hash(&key), now()],
        )?;
        tx.commit()?;
        Ok(Some(key))
    }

    pub fn machine_by_key(&self, key: &str) -> Result<Option<i64>> {
        let sql = "SELECT id FROM machines WHERE key_hash = ?1";
        Ok(self.db().query_row(sql, [hash(key)], |r| r.get(0)).optional()?)
    }

    /// Withdraws a machine's key. Its alerts stay.
    pub fn remove_machine(&self, id: i64) -> Result<bool> {
        Ok(self.db().execute("UPDATE machines SET key_hash = NULL WHERE id = ?1", [id])? > 0)
    }

    pub fn machines(&self) -> Result<Vec<Machine>> {
        let db = self.db();
        let mut query = db.prepare(
            "SELECT id, name, enrolled, last_seen, status,
                    (SELECT count(*) FROM alerts WHERE machine = machines.id AND state = 'open'),
                    guard_seen, open_until
             FROM machines WHERE key_hash IS NOT NULL ORDER BY name, id",
        )?;
        let rows = query.query_map([], |r| {
            Ok(Machine {
                id: r.get(0)?,
                name: r.get(1)?,
                enrolled: r.get(2)?,
                last_seen: r.get(3)?,
                status: json(r, 4)?,
                open: r.get(5)?,
                guard_seen: r.get(6)?,
                open_until: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Lets a machine's services be stopped until then, or not any more.
    pub fn open_until(&self, machine: i64, until: i64) -> Result<()> {
        self.db().execute("UPDATE machines SET open_until = ?2 WHERE id = ?1", params![machine, until])?;
        Ok(())
    }

    /// For how many milliseconds a machine's services may still be stopped.
    pub fn open_for(&self, machine: i64) -> Result<i64> {
        let sql = "SELECT open_until FROM machines WHERE id = ?1";
        let until: i64 = self.db().query_row(sql, [machine], |r| r.get(0))?;
        Ok((until - now()).max(0))
    }

    /// The guard of a machine, or its check, reports beside the sensor. That
    /// says nothing about how the sensor is.
    pub fn report_from_guard(&self, machine: i64, batch: &str, alerts: &mut [Value], tuning: &Tuning) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        tx.execute("UPDATE machines SET guard_seen = ?2 WHERE id = ?1", params![machine, now()])?;
        Store::keep_alerts(&tx, machine, batch, alerts, tuning)?;
        tx.commit()?;
        Ok(())
    }

    // --- alerts

    /// Records a report. An agent that got no answer sends the same batch
    /// again, so alerts already stored under that batch are skipped.
    pub fn report(
        &self,
        machine: i64,
        batch: &str,
        alerts: &mut [Value],
        status: &Value,
        tuning: &Tuning,
    ) -> Result<()> {
        let mut db = self.db();
        let tx = db.transaction()?;
        let sql = "SELECT status FROM machines WHERE id = ?1";
        let earlier = tx.query_row(sql, [machine], |r| json(r, 0))?;
        Store::count_exceptions(&tx, &earlier, status)?;
        tx.execute(
            // A sensor that has just started has no status yet. What we know stays.
            "UPDATE machines SET last_seen = ?2, status = CASE ?3 WHEN 'null' THEN status ELSE ?3 END WHERE id = ?1",
            params![machine, now(), status.to_string()],
        )?;
        Store::keep_alerts(&tx, machine, batch, alerts, tuning)?;
        tx.commit()?;
        Ok(())
    }

    fn keep_alerts(tx: &Connection, machine: i64, batch: &str, alerts: &mut [Value], tuning: &Tuning) -> Result<()> {
        for (i, alert) in alerts.iter_mut().enumerate() {
            let (state, exception) = crate::rules::judge(tuning, alert);
            let rule = alert["rule_id"].as_str().unwrap_or("");
            let stored = tx.execute(
                "INSERT OR IGNORE INTO alerts
                     (machine, ts, kind, level, title, body, tree, batch, rule, program, state, note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    machine,
                    alert["ts"].as_i64().unwrap_or_else(now),
                    alert["kind"].as_str().unwrap_or("rule"),
                    level(alert),
                    alert["title"].as_str().unwrap_or("Untitled"),
                    alert.to_string(),
                    alert["tree"].as_str(),
                    format!("{batch}/{i}"),
                    rule,
                    alert["image"].as_str().unwrap_or(""),
                    state,
                    exception.map_or_else(String::new, |id| format!("Covered by exception {id}")),
                ],
            )?;
            if let (Some(id), 1) = (exception, stored) {
                let sql = "UPDATE exceptions SET hits = hits + 1, last_hit = ?2 WHERE id = ?1";
                tx.execute(sql, params![id, now()])?;
            }
            if state == "quiet" {
                tx.execute(
                    "DELETE FROM alerts WHERE rule = ?1 AND state = 'quiet' AND id <=
                     (SELECT id FROM alerts WHERE rule = ?1 AND state = 'quiet' ORDER BY id DESC LIMIT 1 OFFSET ?2)",
                    params![rule, MAX_QUIET],
                )?;
            }
        }
        Ok(())
    }

    pub fn alerts(&self, filter: &Filter) -> Result<Vec<Alert>> {
        let mut sql = String::from(
            "SELECT a.id, m.id, m.name, a.ts, a.state, a.note, a.body
             FROM alerts a JOIN machines m ON m.id = a.machine WHERE 1",
        );
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        let mut only = |condition: &str, value: rusqlite::types::Value| {
            values.push(value);
            sql.push_str(&format!(" AND {}", condition.replace('?', &format!("?{}", values.len()))));
        };
        match filter.state {
            Some(state) => only("a.state = ?", state.name().to_string().into()),
            None if filter.id.is_none() => only("a.state != ?", State::Quiet.name().to_string().into()),
            None => {}
        }
        if let Some(id) = filter.id {
            only("a.id = ?", id.into());
        }
        if let Some(rule) = &filter.rule {
            only("a.rule = ?", rule.clone().into());
        }
        if let Some(program) = &filter.program {
            only("a.program = ?", program.clone().into());
        }
        if let Some(kind) = &filter.kind {
            only("a.kind = ?", kind.clone().into());
        }
        if let Some(level) = filter.level {
            only("a.level >= ?", level.into());
        }
        if let Some(machine) = filter.machine {
            only("a.machine = ?", machine.into());
        }
        if let Some(tree) = &filter.tree {
            only("a.tree = ?", tree.clone().into());
        }
        if let Some(before) = filter.before {
            only("a.id < ?", before.into());
        }
        if let Some(text) = filter.search.as_deref().filter(|t| !t.is_empty()) {
            only("instr(lower(a.body), lower(?)) > 0", json_text(text).into());
        }
        sql.push_str(&format!(" ORDER BY a.id DESC LIMIT {PAGE}"));
        let db = self.db();
        let mut query = db.prepare(&sql)?;
        let rows = query.query_map(params_from_iter(values), |r| {
            Ok(Alert {
                id: r.get(0)?,
                machine_id: r.get(1)?,
                machine: r.get(2)?,
                ts: r.get(3)?,
                state: r.get(4)?,
                note: r.get(5)?,
                body: json(r, 6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn alert(&self, id: i64) -> Result<Option<Alert>> {
        Ok(self.alerts(&Filter { id: Some(id), ..Default::default() })?.pop())
    }

    /// How usual this alert is: the same rule, and the same program with any rule.
    pub fn seen(&self, id: i64) -> Result<Value> {
        let db = self.db();
        let count = |same: &str| {
            let sql = format!(
                "SELECT count(*), count(DISTINCT a.machine), min(a.ts), max(a.ts), sum(a.state = 'false_alarm')
                 FROM alerts a JOIN alerts b ON b.id = ?1 WHERE a.kind != 'incident' AND {same}"
            );
            db.query_row(&sql, [id], |r| {
                Ok(serde_json::json!({
                    "alerts": r.get::<_, i64>(0)?,
                    "machines": r.get::<_, i64>(1)?,
                    "first": r.get::<_, Option<i64>>(2)?,
                    "last": r.get::<_, Option<i64>>(3)?,
                    "false_alarms": r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                }))
            })
        };
        Ok(serde_json::json!({
            "rule": count("a.rule = b.rule")?,
            "program": count("a.program = b.program AND b.program != ''")?,
        }))
    }

    /// Open alerts per level, and open incidents.
    pub fn open_counts(&self) -> Result<([i64; 5], i64)> {
        let db = self.db();
        let mut levels = [0; 5];
        let mut query = db.prepare(
            "SELECT level, count(*) FROM alerts WHERE state = 'open' AND kind != 'incident' GROUP BY level",
        )?;
        for row in query.query_map([], |r| Ok((r.get::<_, usize>(0)?, r.get(1)?)))? {
            let (level, count) = row?;
            levels[level.min(4)] = count;
        }
        let sql = "SELECT count(*) FROM alerts WHERE state = 'open' AND kind = 'incident'";
        Ok((levels, db.query_row(sql, [], |r| r.get(0))?))
    }

    pub fn update_alert(&self, id: i64, state: State, note: &str) -> Result<bool> {
        let sql = "UPDATE alerts SET state = ?2, note = ?3, changed = ?4 WHERE id = ?1 AND state != 'quiet'";
        Ok(self.db().execute(sql, params![id, state.name(), note, now()])? > 0)
    }

    /// Alerts in the same state, from the same rule and program as this one.
    pub fn similar(&self, id: i64) -> Result<i64> {
        let sql = "SELECT count(*) FROM alerts a JOIN alerts b ON b.id = ?1
                   WHERE a.rule = b.rule AND a.program = b.program AND a.state = b.state AND a.kind = b.kind
                     AND a.id != b.id";
        Ok(self.db().query_row(sql, [id], |r| r.get(0))?)
    }

    /// Closes or reopens an alert together with all that are [`Store::similar`].
    pub fn update_similar(&self, id: i64, state: State, note: &str) -> Result<usize> {
        let sql = "UPDATE alerts SET state = ?2, note = ?3, changed = ?4
                   WHERE state != 'quiet' AND id IN
                     (SELECT a.id FROM alerts a JOIN alerts b ON b.id = ?1
                      WHERE a.rule = b.rule AND a.program = b.program AND a.state = b.state AND a.kind = b.kind)";
        Ok(self.db().execute(sql, params![id, state.name(), note, now()])?)
    }
}

fn json(row: &Row, column: usize) -> rusqlite::Result<Value> {
    Ok(serde_json::from_str(&row.get::<_, String>(column)?).unwrap_or(Value::Null))
}

/// Text as it appears inside stored JSON, where a backslash is doubled.
fn json_text(text: &str) -> String {
    let quoted = Value::from(text).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    impl Store {
        fn send(&self, machine: i64, batch: &str, alerts: &[Value], status: &Value) -> Result<()> {
            self.report(machine, batch, &mut alerts.to_vec(), status, &Tuning::default())
        }
    }

    fn alert(title: &str, level: &str) -> Value {
        json!({"ts": 5, "kind": "rule", "level": level, "title": title, "command_line": r"C:\a\B.exe"})
    }

    #[test]
    fn enrollment_works_once_and_key_can_be_withdrawn() {
        let s = Store::in_memory();
        assert!(s.enroll("guess", "pc").unwrap().is_none());
        let token = s.new_enrollment().unwrap();
        let key = s.enroll(&token, "pc").unwrap().unwrap();
        assert!(s.enroll(&token, "pc").unwrap().is_none(), "token used twice");
        let id = s.machine_by_key(&key).unwrap().unwrap();
        assert!(s.machine_by_key("guess").unwrap().is_none());
        s.send(id, "b", &[alert("x", "high")], &json!({})).unwrap();
        assert!(s.remove_machine(id).unwrap());
        assert!(s.machine_by_key(&key).unwrap().is_none());
        assert!(s.machines().unwrap().is_empty());
        assert_eq!(s.alerts(&Filter::default()).unwrap().len(), 1);
    }

    #[test]
    fn repeated_report_is_stored_once() {
        let s = Store::in_memory();
        let key = s.enroll(&s.new_enrollment().unwrap(), "pc").unwrap().unwrap();
        let id = s.machine_by_key(&key).unwrap().unwrap();
        let batch = [alert("one", "low"), alert("two", "critical")];
        s.send(id, "b1", &batch, &json!({"rules": 1})).unwrap();
        s.send(id, "b1", &batch, &json!({"rules": 2})).unwrap();
        assert_eq!(s.open_counts().unwrap(), ([0, 1, 0, 0, 1], 0));
        s.send(id, "b2", &batch, &json!({"rules": 3})).unwrap();
        assert_eq!(s.alerts(&Filter::default()).unwrap().len(), 4);
        assert_eq!(s.machines().unwrap()[0].status["rules"], 3);
    }

    #[test]
    fn alerts_are_filtered_and_closed() {
        let s = Store::in_memory();
        let key = s.enroll(&s.new_enrollment().unwrap(), "pc").unwrap().unwrap();
        let id = s.machine_by_key(&key).unwrap().unwrap();
        let mut incident = alert("tree", "critical");
        incident["tree"] = "7-1".into();
        incident["kind"] = "incident".into();
        s.send(id, "b", &[alert("one", "low"), alert("two", "high"), incident], &json!({})).unwrap();
        let titles = |f: Filter| -> Vec<String> {
            let found = s.alerts(&f).unwrap();
            found.iter().map(|a| a.body["title"].as_str().unwrap().to_string()).collect()
        };
        assert_eq!(titles(Filter::default()), ["tree", "two", "one"], "newest first");
        assert_eq!(titles(Filter { level: Some(3), kind: Some("rule".into()), ..Default::default() }), ["two"]);
        assert_eq!(titles(Filter { search: Some(r"c:\A\b".into()), ..Default::default() }).len(), 3);
        assert!(titles(Filter { search: Some("' OR 1=1 --".into()), ..Default::default() }).is_empty());
        assert_eq!(titles(Filter { tree: Some("7-1".into()), ..Default::default() }), ["tree"]);
        assert_eq!(s.open_counts().unwrap(), ([0, 1, 0, 1, 0], 1));

        let first = s.alerts(&Filter::default()).unwrap()[2].id;
        assert!(s.update_alert(first, State::FalseAlarm, "my backup").unwrap());
        assert!(!s.update_alert(999, State::Resolved, "").unwrap());
        assert_eq!(titles(Filter { state: Some(State::Open), ..Default::default() }), ["tree", "two"]);
        assert_eq!(titles(Filter { before: Some(first + 1), ..Default::default() }), ["one"]);
    }

    #[test]
    fn older_database_is_extended() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute_batch(
            r#"INSERT INTO machines VALUES (1, 'pc', NULL, 0, 0, '{}');
               INSERT INTO alerts (machine, ts, kind, level, title, body, batch)
               VALUES (1, 5, 'rule', 3, 't', '{"rule_id": "r", "image": "C:\\a.exe"}', 'b')"#,
        )
        .unwrap();
        let s = Store::with(db).unwrap();
        let group = &s.groups(0).unwrap()[0];
        assert_eq!((group.rule.as_str(), group.program.as_str(), group.count), ("r", r"C:\a.exe", 1));
    }

    #[test]
    fn password_and_sessions() {
        let s = Store::in_memory();
        assert!(!s.has_password().unwrap() && !s.check_password("").unwrap());
        s.set_password("first password").unwrap();
        assert!(s.check_password("first password").unwrap() && !s.check_password("First password").unwrap());
        let token = s.start_session().unwrap();
        assert!(s.session_valid(&token).unwrap() && !s.session_valid("guess").unwrap());
        s.set_password("second password").unwrap();
        assert!(!s.session_valid(&token).unwrap(), "a new password signs everyone out");
        let token = s.start_session().unwrap();
        s.end_session(&token).unwrap();
        assert!(!s.session_valid(&token).unwrap());
    }
}
