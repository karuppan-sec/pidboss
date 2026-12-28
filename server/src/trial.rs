//! Tries a rule on what the machines told so far: the programs around earlier
//! alerts, and the latest things that each of them did. That is far from all
//! that happened there, so silence here proves little, but a match says much.

use crate::store::Store;
use anyhow::Result;
use edr::event::{Event, Gaps};
use edr::sigma::{Rule, View};
use edr::story::DOING_CHARS;
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

/// Nobody waits longer than this for an answer.
const PATIENCE: Duration = Duration::from_secs(3);
/// Different matches that are shown. All are counted.
const SHOWN: usize = 12;
const MAX_ABOVE: usize = 64;

#[derive(Debug, Default, Serialize)]
pub struct Past {
    /// Whether the server keeps what this rule looks at.
    pub kept: bool,
    /// Only the latest few things that a program did are kept.
    pub partly: bool,
    /// Events that the rule could judge.
    pub looked: usize,
    pub count: usize,
    /// Others, of which something is not known that the rule asks for.
    pub unknown: usize,
    /// Older ones were left out, as there was no time.
    pub cut: bool,
    pub oldest: Option<u64>,
    pub hits: Vec<Hit>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub machine: String,
    pub image: String,
    pub command_line: String,
    /// What it did, for rules that look at that.
    pub what: String,
    pub why: Vec<String>,
    pub count: usize,
    pub last: u64,
    /// The latest alert in the same process tree.
    pub alert: Option<i64>,
    #[serde(skip)]
    place: (i64, String),
}

/// As the sensor tells it, see `edr::story`.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Tree {
    nodes: Vec<Node>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Node {
    key: String,
    parent: Option<String>,
    pid: u32,
    start: u64,
    seen_start: bool,
    image: String,
    command_line: String,
    user: String,
    integrity: String,
    description: String,
    company: String,
    original_name: String,
    doings: Doings,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Doings {
    latest: Vec<Doing>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Doing {
    kind: String,
    what: String,
    ts: u64,
}

/// Which kept doings stand for a kind of event. A rule about new files is also
/// asked about renamed ones.
fn doing(category: &str) -> &'static [&'static str] {
    match category {
        "dns_query" => &["looked_up"],
        "file_event" => &["wrote", "renamed"],
        "network_connection" => &["connected", "accepted"],
        _ => &[],
    }
}

/// Who acted, with everything above it. Fields that are only told about a
/// starting program are added by [`starts`].
fn by_whom(node: &Node, by_key: &HashMap<&str, &Node>, category: &str, ts: u64) -> Event {
    let fields = BTreeMap::from([("ProcessId".to_string(), node.pid.into())]);
    let mut e = Event { ts, category: category.into(), gaps: Gaps::UNKEPT.with(Gaps::CUT), fields };
    e.set_default("Image", &node.image);
    e.set_default("CommandLine", &node.command_line);
    let (mut above, mut next, mut whole) = (String::new(), node.parent.as_deref(), true);
    for depth in 0..MAX_ABOVE {
        let Some(key) = next else { break };
        let Some(p) = by_key.get(key) else {
            whole = false;
            break;
        };
        if depth == 0 {
            e.fields.insert("ParentProcessId".into(), p.pid.into());
            e.set_default("ParentImage", &p.image);
            e.set_default("ParentCommandLine", &p.command_line);
        }
        above.push_str(&p.image);
        above.push('|');
        next = p.parent.as_deref();
    }
    if whole {
        e.set_default("AncestorImages", &above);
    } else {
        e.gaps = e.gaps.with(Gaps::PARENT);
    }
    e
}

fn starts(mut e: Event, node: &Node) -> Event {
    // What the program does not say about itself, the sensor did not hear either.
    for (field, value) in [
        ("User", &node.user),
        ("IntegrityLevel", &node.integrity),
        ("Description", &node.description),
        ("Company", &node.company),
        ("OriginalFileName", &node.original_name),
    ] {
        e.set_default(field, value);
    }
    e
}

/// Adds what was done, which is kept as a text for people.
fn did(mut e: Event, kind: &str, what: &str) -> Option<Event> {
    let field = match kind {
        "looked_up" => "QueryName",
        "wrote" => "TargetFilename",
        "renamed" => {
            // Without the arrow or with the end missing, nobody knows the new name.
            if let Some((old, new)) = what.split_once(" → ").filter(|_| what.chars().count() < DOING_CHARS) {
                e.set_default("SourceFilename", old);
                e.set_default("TargetFilename", new);
            }
            return Some(e);
        }
        _ => {
            // `name (address:port)`, or only the address and port.
            let (host, address) = match what.strip_suffix(')').and_then(|w| w.rsplit_once(" (")) {
                Some((host, address)) => (host, address),
                None => ("", what),
            };
            let (ip, port) = address.rsplit_once(':')?;
            // The kept address is always the other side's.
            let outgoing = kind == "connected";
            let side = if outgoing { "Destination" } else { "Source" };
            for (part, value) in [("Hostname", host), ("Ip", ip), ("Port", port)] {
                e.set_default(&format!("{side}{part}"), value);
            }
            e.set_default("Initiated", if outgoing { "true" } else { "false" });
            if !outgoing {
                e.gaps = e.gaps.with(Gaps::HERE);
            }
            return Some(e);
        }
    };
    e.set_default(field, what);
    Some(e)
}

/// `None` if the event does not say enough.
fn judge(rule: &Rule, e: &Event) -> (Option<bool>, Vec<String>) {
    let view = View::new(e);
    let verdict = rule.verdict(&view);
    (verdict, if verdict == Some(true) { rule.explain(&view) } else { Vec::new() })
}

pub fn among_past(store: &Store, rule: &Rule) -> Result<Past> {
    let kinds = doing(&rule.category);
    let of_starts = rule.category == "process_creation";
    if (!of_starts && kinds.is_empty()) || !rule.can_fire(Gaps::UNKEPT) {
        return Ok(Past::default());
    }
    let mut past = Past { kept: true, partly: !of_starts, ..Past::default() };
    let begun = Instant::now();
    let mut seen: HashSet<(i64, String)> = HashSet::new();
    let mut found: HashMap<(i64, String, String, String), Hit> = HashMap::new();
    for row in store.told_trees()? {
        if begun.elapsed() > PATIENCE {
            past.cut = true;
            break;
        }
        let Some((id, machine, name, body)) = store.told_tree(row)? else { continue };
        let tree: Tree = serde_json::from_str(&body).unwrap_or_default();
        let by_key: HashMap<&str, &Node> = tree.nodes.iter().map(|n| (n.key.as_str(), n)).collect();
        for node in &tree.nodes {
            // Programs such as the desktop are part of many trees.
            if !seen.insert((machine, node.key.clone())) {
                continue;
            }
            let events: Vec<(Event, &str)> = if of_starts {
                // Those that ran before the sensor did were never judged.
                if !node.seen_start {
                    continue;
                }
                vec![(starts(by_whom(node, &by_key, &rule.category, node.start), node), "")]
            } else {
                let event = |d: &Doing| did(by_whom(node, &by_key, &rule.category, d.ts), &d.kind, &d.what);
                let of_kind = node.doings.latest.iter().filter(|d| kinds.contains(&d.kind.as_str()));
                of_kind.filter_map(|d| Some((event(d)?, d.what.as_str()))).collect()
            };
            for (event, what) in events {
                let ts = event.ts;
                let (verdict, why) = judge(rule, &event);
                if verdict.is_none() {
                    past.unknown += 1;
                    continue;
                }
                past.looked += 1;
                past.oldest = Some(past.oldest.map_or(ts, |o| o.min(ts)));
                if verdict == Some(false) {
                    continue;
                }
                past.count += 1;
                let same = (machine, node.image.to_lowercase(), node.command_line.clone(), what.to_string());
                let hit = found.entry(same).or_insert_with(|| Hit {
                    machine: name.clone(),
                    image: node.image.clone(),
                    command_line: node.command_line.clone(),
                    what: what.into(),
                    why,
                    count: 0,
                    last: 0,
                    alert: None,
                    place: (machine, id.clone()),
                });
                hit.count += 1;
                hit.last = hit.last.max(ts);
            }
        }
    }
    past.hits = found.into_values().collect();
    past.hits.sort_by_key(|h| std::cmp::Reverse((h.count, h.last)));
    past.hits.truncate(SHOWN);
    for hit in &mut past.hits {
        hit.alert = store.latest_alert_of(hit.place.0, &hit.place.1)?;
    }
    Ok(past)
}

impl Store {
    /// Process trees that machines told about, the latest first.
    fn told_trees(&self) -> Result<Vec<i64>> {
        let db = self.db();
        let mut query = db.prepare("SELECT rowid FROM stories ORDER BY changed DESC")?;
        let rows = query.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// One at a time, so that nobody else waits long for the database.
    fn told_tree(&self, row: i64) -> Result<Option<(String, i64, String, String)>> {
        let sql = "SELECT s.tree, s.machine, m.name, s.body FROM stories s JOIN machines m ON m.id = s.machine
                   WHERE s.rowid = ?1";
        let read = |r: &rusqlite::Row| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?));
        Ok(self.db().query_row(sql, [row], read).optional()?)
    }

    fn latest_alert_of(&self, machine: i64, tree: &str) -> Result<Option<i64>> {
        let sql = "SELECT id FROM alerts WHERE machine = ?1 AND tree = ?2 AND state != 'quiet' ORDER BY id DESC LIMIT 1";
        Ok(self.db().query_row(sql, params![machine, tree], |r| r.get(0)).optional()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edr::story::COMMAND_CHARS;
    use serde_json::{json, Value};

    fn rule(category: &str, detection: &str) -> Rule {
        let text = format!("title: T\nid: t\nlevel: low\nlogsource: {{category: {category}}}\ndetection: {{s: {detection}, condition: s}}\n");
        Rule::parse(&text).unwrap()
    }

    fn told(trees: &[Value]) -> Store {
        let store = Store::in_memory();
        let key = store.enroll(&store.new_enrollment().unwrap(), "PC").unwrap().unwrap();
        store.keep_stories(store.machine_by_key(&key).unwrap().unwrap(), trees).unwrap();
        store
    }

    fn office() -> Store {
        let long = format!("cmd {}", "x".repeat(COMMAND_CHARS - 4));
        let first = json!({ "tree": "1-1", "hidden": 0, "nodes": [
            { "key": "0-0", "parent": null, "pid": 9, "start": 0, "seen_start": false, "image": r"C:\Windows\explorer.exe" },
            { "key": "1-1", "parent": "0-0", "start": 1, "seen_start": true, "image": r"C:\winword.exe", "command_line": "winword", "user": r"PC\me" },
            { "key": "2-2", "parent": "1-1", "start": 2, "seen_start": true, "image": r"C:\cmd.exe", "command_line": "cmd /c x", "original_name": "Cmd.Exe",
              "doings": { "counts": {}, "latest": [
                { "kind": "looked_up", "what": "bad.example", "ts": 5 },
                { "kind": "connected", "what": "bad.example (2001:db8::1:443)", "ts": 6 },
                { "kind": "connected", "what": "192.0.2.1:80", "ts": 7 },
                { "kind": "wrote", "what": r"C:\Users\me\a.exe", "ts": 8 },
                { "kind": "renamed", "what": r"C:\a.docx → C:\a.docx.locked", "ts": 9 },
                { "kind": "renamed", "what": format!(r"C:\b.docx → C:\{}", "x".repeat(DOING_CHARS - 13)), "ts": 9 },
                { "kind": "accepted", "what": "192.0.2.9:50123", "ts": 10 }] } },
            { "key": "3-3", "parent": "1-1", "start": 3, "seen_start": true, "image": r"C:\cmd.exe", "command_line": "cmd /c x" },
        ]});
        let second = json!({ "tree": "4-4", "hidden": 0, "nodes": [
            { "key": "0-0", "parent": null, "start": 0, "seen_start": false, "image": r"C:\Windows\explorer.exe" },
            { "key": "1-1", "parent": "0-0", "start": 1, "seen_start": true, "image": r"C:\winword.exe", "command_line": "winword", "user": r"PC\me" },
            { "key": "4-4", "parent": "8-8", "start": 4, "seen_start": true, "image": r"C:\orphan.exe", "command_line": long },
        ]});
        told(&[first, second])
    }

    fn numbers(store: &Store, category: &str, detection: &str) -> (usize, usize, usize) {
        let past = among_past(store, &rule(category, detection)).unwrap();
        assert!(past.kept && !past.cut);
        (past.looked, past.count, past.unknown)
    }

    #[test]
    fn programs_that_ran_are_tried() {
        let s = office();
        let of = |detection: &str| numbers(&s, "process_creation", detection);
        // Four started while someone watched. The orphan's parent is not known.
        assert_eq!(of(r"{ParentImage|endswith: '\winword.exe'}"), (3, 2, 1));
        assert_eq!(of(r"{AncestorImages|contains: 'explorer.exe'}"), (3, 3, 1));
        assert_eq!(of(r"{Image|endswith: '\explorer.exe'}"), (4, 0, 0));
        assert_eq!(of("{OriginalFileName: Cmd.Exe}"), (4, 1, 0));
        assert_eq!(of("{User|exists: true}"), (4, 1, 0));
        assert_eq!(of("{CommandLine|startswith: 'winword'}"), (4, 1, 0));
        assert_eq!(of("[{Image|contains: cmd}, {Hashes|contains: x}]"), (2, 2, 2));
        assert_eq!(of("['winword']"), (3, 3, 1), "a search in everything cannot say no");
        let past = among_past(&s, &rule("process_creation", r"{ParentImage|endswith: '\winword.exe'}")).unwrap();
        assert_eq!((past.hits.len(), past.hits[0].count, past.hits[0].last), (1, 2, 3), "alike, so one line");
        assert_eq!((past.oldest, past.hits[0].machine.as_str(), past.hits[0].alert), (Some(1), "PC", None));
    }

    #[test]
    fn a_missing_end_leaves_open_what_it_could_say() {
        let s = office();
        let of = |detection: &str| {
            let text = format!("title: T\nid: t\nlevel: low\nlogsource: {{category: process_creation}}\ndetection: {{a: {{Image|endswith: orphan.exe}}, {detection}}}\n");
            let past = among_past(&s, &Rule::parse(&text).unwrap()).unwrap();
            (past.count, past.unknown)
        };
        for (test, count, unknown) in [
            ("{CommandLine|contains: xxx}", 1, 0),
            ("{CommandLine|contains: yyy}", 0, 1),
            ("{CommandLine|contains|all: [cmd, xxx]}", 1, 0),
            ("{CommandLine|contains|all: [cmd, yyy]}", 0, 1),
            ("{CommandLine|contains: [cmd, yyy]}", 1, 0),
            ("{CommandLine|startswith: cmd}", 1, 0),
            ("{CommandLine|startswith: powershell}", 0, 0),
            ("{CommandLine|endswith: xxx}", 0, 1),
            ("{CommandLine: cmd}", 0, 0),
            ("{CommandLine|re: x$}", 0, 1),
            ("{CommandLine: null}", 0, 0),
        ] {
            assert_eq!(of(&format!("b: {test}, condition: a and b")), (count, unknown), "{test}");
        }
        assert_eq!(of("f: {CommandLine|contains: fine}, condition: a and not f"), (0, 1), "it could have been fine");
        assert_eq!(of("f: {CommandLine|contains: xxx}, condition: a and not f"), (0, 0));
    }

    #[test]
    fn what_programs_did_is_tried_where_it_is_kept() {
        let s = office();
        assert_eq!(numbers(&s, "dns_query", "{QueryName|endswith: .example, Image|endswith: cmd.exe}"), (1, 1, 0));
        assert_eq!(numbers(&s, "file_event", "{TargetFilename|endswith: .exe}"), (2, 1, 1));
        assert_eq!(numbers(&s, "file_event", "{TargetFilename|endswith: .locked}"), (2, 1, 1));
        let connected = |detection: &str| numbers(&s, "network_connection", detection);
        assert_eq!(connected("{DestinationPort: 80, DestinationIp|cidr: 192.0.2.0/24}"), (2, 1, 1));
        assert_eq!(connected("{DestinationHostname: bad.example, DestinationIp: '2001:db8::1'}"), (2, 1, 1));
        assert_eq!(connected("{Initiated: 'false', Image|endswith: cmd.exe}"), (3, 1, 0));
        assert_eq!(connected("{Initiated: 'false', DestinationPort: 3389}"), (2, 0, 1), "nobody kept which port it was");
    }

    #[test]
    fn what_is_not_kept_is_said() {
        let kept = |category: &str, detection: &str| among_past(&office(), &rule(category, detection)).unwrap().kept;
        assert!(kept("process_creation", "{Image: x}"));
        assert!(!kept("process_creation", "{Hashes|contains: x}"));
        assert!(!kept("process_creation", "{Image|fieldref: Product}"));
        assert!(!kept("registry_set", "{TargetObject: x}"));
    }

    #[test]
    fn odd_trees_do_no_harm() {
        let circle = json!({ "tree": "1-1", "nodes": [
            { "key": "1-1", "parent": "2-2", "start": 1, "seen_start": true, "image": "a" },
            { "key": "2-2", "parent": "1-1", "start": 1, "seen_start": true, "image": "b" }, 7 ] });
        let s = told(&[circle, json!({ "tree": "3-3", "nodes": [{ "key": 5 }] })]);
        assert!(among_past(&s, &rule("process_creation", "{Image: a}")).unwrap().kept);
    }
}
