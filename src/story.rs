//! The processes around an alert and what each of them did, so that an analyst
//! can follow what happened without access to the machine.

use crate::event::Event;
use crate::proctree::{Proc, ProcId, ProcessTree};
use serde::Serialize;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};

/// The latest of each kind are kept for every process.
const DOINGS: usize = 12;
pub const DOING_CHARS: usize = 260;
/// Rights to a process that allow asking about it, waiting for it and reading
/// its security settings, but not reading its memory or changing anything.
const JUST_LOOKING: u32 = 0x12_1400;
pub const COMMAND_CHARS: usize = 2_000;
const MAX_NODES: usize = 120;
/// Processes that raised an alert, per tree.
const MAX_ALERTED: usize = 40;
/// How long a tree is followed after its latest alert.
const FOLLOW_MS: u64 = 5 * 60_000;
/// When to tell what is new, after the first alert and then after each telling.
const PAUSES: [u64; 5] = [500, 2_000, 8_000, 30_000, 60_000];
/// Told at once. The others wait for their turn.
const AT_ONCE: usize = 3;

#[derive(Debug, Clone, PartialEq, Hash, Serialize)]
pub struct Doing {
    pub kind: &'static str,
    pub what: String,
    pub ts: u64,
}

/// What a process did, as far as rules need such events at all.
#[derive(Debug, Clone, Default, PartialEq, Hash, Serialize)]
pub struct Doings {
    pub counts: BTreeMap<&'static str, u32>,
    pub latest: VecDeque<Doing>,
}

impl Doings {
    pub fn note(&mut self, event: &Event) {
        let text = |name: &str| event.text(name).unwrap_or_default();
        let (kind, what) = match event.category.as_str() {
            "network_connection" => {
                let outgoing = text("Initiated") != "false";
                let side = if outgoing { "Destination" } else { "Source" };
                let address = format!("{}:{}", text(&format!("{side}Ip")), text(&format!("{side}Port")));
                let host = text(&format!("{side}Hostname"));
                let what = if host.is_empty() { address } else { format!("{host} ({address})") };
                (if outgoing { "connected" } else { "accepted" }, what)
            }
            "dns_query" => ("looked_up", text("QueryName").into_owned()),
            "file_event" => ("wrote", text("TargetFilename").into_owned()),
            "file_delete" => ("deleted", text("TargetFilename").into_owned()),
            "file_rename" => ("renamed", format!("{} → {}", text("SourceFilename"), text("TargetFilename"))),
            "registry_set" | "registry_add" | "registry_delete" | "registry_event" => {
                ("registry", text("TargetObject").into_owned())
            }
            "process_access" => {
                let rights = event.number("GrantedAccess").unwrap_or(0);
                if rights & !JUST_LOOKING == 0 {
                    return;
                }
                ("opened", format!("{} ({})", text("TargetImage"), text("GrantedAccess")))
            }
            "create_remote_thread" => {
                let module = text("StartModule");
                let start = match (event.text("StartModule"), text("StartFunction")) {
                    (None, _) => String::new(),
                    (Some(m), _) if m.is_empty() => ", in memory that belongs to no file".into(),
                    (Some(_), function) if function.is_empty() => format!(", in {module}"),
                    (Some(_), function) => format!(", in {module} ({function})"),
                };
                ("injected", format!("{}{start}", text("TargetImage")))
            }
            _ => return,
        };
        *self.counts.entry(kind).or_default() += 1;
        let what: String = what.chars().take(DOING_CHARS).collect();
        if what.is_empty() || self.latest.iter().any(|d| d.kind == kind && d.what == what) {
            return;
        }
        if self.latest.iter().filter(|d| d.kind == kind).count() == DOINGS {
            let oldest = self.latest.iter().position(|d| d.kind == kind);
            oldest.map(|i| self.latest.remove(i));
        }
        self.latest.push_back(Doing { kind, what, ts: event.ts });
    }
}

/// What Windows and the program say about a process.
#[derive(Debug, Clone, Default, PartialEq, Hash, Serialize)]
pub struct About {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub integrity: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub company: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub original_name: String,
}

impl About {
    pub fn new(event: &Event) -> About {
        let text = |name: &str| event.text(name).map(|t| t.chars().take(200).collect()).unwrap_or_default();
        About {
            user: text("User"),
            integrity: text("IntegrityLevel"),
            description: text("Description"),
            company: text("Company"),
            original_name: text("OriginalFileName"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Hash, Serialize)]
pub struct Node {
    /// Process IDs are reused, so the start time is part of it.
    pub key: String,
    pub parent: Option<String>,
    pub pid: u32,
    /// When it started, or when we first saw it if it was running before us.
    pub start: u64,
    pub seen_start: bool,
    pub end: Option<u64>,
    pub image: String,
    pub command_line: String,
    #[serde(flatten)]
    pub about: About,
    pub doings: Doings,
}

#[derive(Debug, Clone, PartialEq, Hash, Serialize)]
pub struct Story {
    /// As alerts name it.
    pub tree: String,
    pub nodes: Vec<Node>,
    /// Processes of this tree that are left out, because there are so many.
    pub hidden: usize,
}

pub fn key(p: &Proc) -> String {
    format!("{}-{}", p.pid, p.start)
}

struct Followed {
    alerted: Vec<ProcId>,
    until: u64,
    next: u64,
    told: usize,
    last: u64,
}

/// The trees that raised alerts lately.
#[derive(Default)]
pub struct Stories(HashMap<ProcId, Followed>);

impl Stories {
    pub fn follow(&mut self, root: ProcId, proc: ProcId, ts: u64) {
        let new = Followed { alerted: Vec::new(), until: 0, next: u64::MAX, told: 0, last: 0 };
        let f = self.0.entry(root).or_insert(new);
        if !f.alerted.contains(&proc) {
            f.alerted.truncate(MAX_ALERTED - 1);
            f.alerted.insert(0, proc);
        }
        f.until = ts + FOLLOW_MS;
        f.next = f.next.min(ts + PAUSES[0]);
        f.told = f.told.min(1);
    }

    /// What is new by now. Trees that did not change are left out.
    pub fn due(&mut self, tree: &ProcessTree, now: u64) -> Vec<Story> {
        let mut due: Vec<ProcId> = self.0.iter().filter(|(_, f)| f.next <= now).map(|(id, _)| *id).collect();
        due.sort_by_key(|id| self.0[id].next);
        // At the very end there is no other turn.
        due.truncate(if now == u64::MAX { due.len() } else { AT_ONCE });
        let mut out = Vec::new();
        for root in due {
            let Some(f) = self.0.get_mut(&root) else { continue };
            f.told += 1;
            f.next = now.saturating_add(PAUSES[f.told.min(PAUSES.len() - 1)]);
            let over = now >= f.until;
            if let Some(story) = tell(tree, root, &f.alerted) {
                let mut hasher = DefaultHasher::new();
                story.hash(&mut hasher);
                let hash = hasher.finish();
                if hash != f.last {
                    f.last = hash;
                    out.push(story);
                }
            }
            if over {
                self.0.remove(&root);
            }
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn retain(&mut self, known: impl Fn(ProcId) -> bool) {
        self.0.retain(|id, _| known(*id));
    }
}

/// The tree below `root` and what started it. If it is too large, whatever is
/// closest to the alerts stays.
fn tell(tree: &ProcessTree, root: ProcId, alerted: &[ProcId]) -> Option<Story> {
    let top = tree.get(root)?;
    let mut below: Vec<&Proc> =
        tree.iter().filter(|p| p.id == root || tree.ancestors(p.id).iter().any(|a| a.id == root)).collect();
    below.sort_by_key(|p| std::cmp::Reverse(p.start));

    let mut chosen: Vec<&Proc> = tree.ancestors(root);
    let above = chosen.len();
    chosen.push(top);
    let mut taken: HashSet<ProcId> = chosen.iter().map(|p| p.id).collect();
    let near = alerted.iter().flat_map(|id| tree.get(*id).into_iter().chain(tree.ancestors(*id)));
    let children = below.iter().copied().filter(|p| p.parent.is_some_and(|parent| alerted.contains(&parent)));
    // Any other process only after its parent, so that no branch hangs loose.
    let mut others: Vec<&Proc> = below.clone();
    others.sort_by_key(|p| (tree.ancestors(p.id).len(), std::cmp::Reverse(p.start)));
    for p in near.chain(children).chain(others) {
        if chosen.len() >= MAX_NODES {
            break;
        }
        if taken.insert(p.id) {
            chosen.push(p);
        }
    }
    let hidden = (above + below.len()).saturating_sub(chosen.len());
    let nodes = chosen
        .into_iter()
        .map(|p| Node {
            key: key(p),
            parent: p.parent.and_then(|id| tree.get(id)).map(key),
            pid: p.pid,
            start: p.start,
            seen_start: p.seen_start,
            end: p.end,
            image: p.image.clone(),
            command_line: p.command_line.chars().take(COMMAND_CHARS).collect(),
            about: p.about.clone(),
            doings: p.doings.clone(),
        })
        .collect();
    Some(Story { tree: key(top), nodes, hidden })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn event(category: &str, fields: serde_json::Value) -> Event {
        let mut e = json!({ "ts": 5, "category": category });
        e.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
        serde_json::from_value(e).unwrap()
    }

    #[test]
    fn latest_doings_are_kept_and_all_are_counted() {
        let mut d = Doings::default();
        for i in 0..30 {
            d.note(&event("file_event", json!({ "TargetFilename": format!("C:\\{i}") })));
            d.note(&event("dns_query", json!({ "QueryName": "same.example" })));
        }
        d.note(&event(
            "network_connection",
            json!({ "Initiated": "true", "DestinationIp": "192.0.2.1", "DestinationPort": 443, "DestinationHostname": "a.example" }),
        ));
        assert_eq!((d.counts["wrote"], d.counts["looked_up"]), (30, 30));
        let of = |kind| d.latest.iter().filter(|x| x.kind == kind).map(|x| x.what.as_str()).collect::<Vec<_>>();
        assert_eq!(of("wrote").len(), DOINGS);
        assert_eq!(of("wrote").last(), Some(&"C:\\29"));
        assert_eq!(of("looked_up"), ["same.example"]);
        assert_eq!(of("connected"), ["a.example (192.0.2.1:443)"]);
    }

    #[test]
    fn reaching_into_other_programs_is_told() {
        let mut d = Doings::default();
        let open = |rights| json!({ "TargetImage": "lsass.exe", "GrantedAccess": rights });
        d.note(&event("process_access", open("0x1400")));
        assert!(d.counts.is_empty(), "just looking");
        d.note(&event("process_access", open("0x1410")));
        for more in [json!({}), json!({ "StartModule": "" }), json!({ "StartModule": "k.dll", "StartFunction": "f" })] {
            let mut fields = json!({ "TargetImage": "a.exe" });
            fields.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            d.note(&event("create_remote_thread", fields));
        }
        let told: Vec<_> = d.latest.iter().map(|x| (x.kind, x.what.as_str())).collect();
        let nowhere = "a.exe, in memory that belongs to no file";
        let want = [("opened", "lsass.exe (0x1410)"), ("injected", "a.exe"), ("injected", nowhere), ("injected", "a.exe, in k.dll (f)")];
        assert_eq!(told, want);
    }

    #[test]
    fn a_story_shows_relatives_but_not_strangers() {
        let mut tree = ProcessTree::default();
        let shell = tree.create(1, 1, "explorer.exe", "", None);
        let stranger = tree.create(9, 1, "chrome.exe", "", Some(shell));
        let word = tree.create(2, 2, "winword.exe", "", Some(shell));
        let cmd = tree.create(3, 3, "cmd.exe", "", Some(word));
        let sibling = tree.create(4, 3, "splwow64.exe", "", Some(word));
        let ping = tree.create(5, 4, "ping.exe", "", Some(cmd));
        let story = tell(&tree, word, &[cmd]).unwrap();
        let has = |id| story.nodes.iter().any(|n| n.key == key(tree.get(id).unwrap()));
        assert!([shell, word, cmd, sibling, ping].into_iter().all(has));
        assert!(!has(stranger));
        assert_eq!((story.tree.as_str(), story.hidden), ("2-2", 0));
    }

    #[test]
    fn a_huge_tree_keeps_what_is_near_the_alert() {
        let mut tree = ProcessTree::default();
        let root = tree.create(1, 1, "root.exe", "", None);
        for i in 0..500 {
            tree.create(1_000 + i, 2, "worker.exe", "", Some(root));
        }
        let bad = tree.create(2, 1, "bad.exe", "", Some(root));
        let child = tree.create(3, 1, "child.exe", "", Some(bad));
        let story = tell(&tree, root, &[bad]).unwrap();
        assert_eq!(story.nodes.len(), MAX_NODES);
        assert_eq!(story.hidden, 503 - MAX_NODES);
        for id in [root, bad, child] {
            assert!(story.nodes.iter().any(|n| n.key == key(tree.get(id).unwrap())));
        }
        for n in &story.nodes {
            assert!(n.parent.as_ref().is_none_or(|p| story.nodes.iter().any(|m| m.key == *p)));
        }
    }

    #[test]
    fn a_story_is_told_again_only_when_something_changed() {
        let mut tree = ProcessTree::default();
        let mut stories = Stories::default();
        let p = tree.create(1, 1_000, "a.exe", "", None);
        stories.follow(p, p, 1_000);
        assert!(stories.due(&tree, 1_100).is_empty(), "too soon");
        assert_eq!(stories.due(&tree, 1_500).len(), 1);
        assert!(stories.due(&tree, 20_000).is_empty(), "nothing new");
        tree.create(2, 21_000, "b.exe", "", Some(p));
        assert_eq!(stories.due(&tree, 90_000)[0].nodes.len(), 2);
        stories.due(&tree, 1_000 + FOLLOW_MS);
        assert!(stories.is_empty(), "followed only for a while");
    }
}
