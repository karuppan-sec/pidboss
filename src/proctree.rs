use crate::story::{About, Doings};
use std::collections::{HashMap, HashSet};

/// Unique for the lifetime of the engine. Windows reuses PIDs quickly, so a
/// PID alone must never identify a process.
pub type ProcId = u64;

/// Events can arrive slightly after the process that caused them has exited.
const EXIT_GRACE_MS: u64 = 5_000;
/// How long exited processes stay available for context.
const RETENTION_MS: u64 = 10 * 60 * 1_000;
/// How far apart two reports of one process start can be.
const SAME_START_MS: u64 = 1_000;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub struct Proc {
    pub id: ProcId,
    pub pid: u32,
    pub start: u64,
    pub end: Option<u64>,
    pub image: String,
    pub command_line: String,
    pub parent: Option<ProcId>,
    /// We saw it start, so `start` is exact.
    pub seen_start: bool,
    pub about: About,
    pub doings: Doings,
}

#[derive(Default)]
pub struct ProcessTree {
    procs: HashMap<ProcId, Proc>,
    /// Most recent process seen for each PID, including recently exited ones.
    by_pid: HashMap<u32, ProcId>,
    next: ProcId,
}

impl ProcessTree {
    pub fn get(&self, id: ProcId) -> Option<&Proc> {
        self.procs.get(&id)
    }

    pub fn get_mut(&mut self, id: ProcId) -> Option<&mut Proc> {
        self.procs.get_mut(&id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Proc> {
        self.procs.values()
    }

    pub fn len(&self) -> usize {
        self.procs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    /// Records a new process. Any older process on the same PID is closed.
    pub fn create(
        &mut self,
        pid: u32,
        ts: u64,
        image: &str,
        command_line: &str,
        parent: Option<ProcId>,
    ) -> ProcId {
        if let Some(old) = self.by_pid.get(&pid).and_then(|id| self.procs.get_mut(id)) {
            old.end.get_or_insert(ts);
        }
        self.next += 1;
        let id = self.next;
        self.procs.insert(
            id,
            Proc {
                id,
                pid,
                start: ts,
                end: None,
                image: image.to_string(),
                command_line: command_line.to_string(),
                parent,
                seen_start: false,
                about: About::default(),
                doings: Doings::default(),
            },
        );
        self.by_pid.insert(pid, id);
        id
    }

    /// Finds the process that owned `pid` at `ts`.
    ///
    /// If the event names an image that contradicts what we know, the PID was
    /// reused and we missed it. In that case, and for processes that started
    /// before the agent did, a placeholder is recorded from the event itself.
    pub fn resolve(
        &mut self,
        pid: u32,
        ts: u64,
        image: Option<&str>,
        command_line: Option<&str>,
    ) -> Option<ProcId> {
        if let Some(known) = self.by_pid.get(&pid).and_then(|id| self.procs.get(id)) {
            if known.start > ts {
                return None; // late event for an earlier owner of this PID
            }
            let running = known.end.is_none_or(|end| ts <= end + EXIT_GRACE_MS);
            let same_image = image.is_none_or(|i| known.image.eq_ignore_ascii_case(i));
            if running && same_image {
                return Some(known.id);
            }
        }
        image.map(|i| self.create(pid, ts, i, command_line.unwrap_or(""), None))
    }

    /// Finds a process whose start was already recorded. Sysmon and the
    /// Security log can both report the same one.
    pub fn just_started(&self, pid: u32, ts: u64, image: &str) -> Option<ProcId> {
        let p = self.by_pid.get(&pid).and_then(|id| self.procs.get(id))?;
        let same = p.end.is_none() && p.image.eq_ignore_ascii_case(image);
        (same && p.start.abs_diff(ts) <= SAME_START_MS).then_some(p.id)
    }

    pub fn exit(&mut self, id: ProcId, ts: u64) {
        if let Some(p) = self.procs.get_mut(&id) {
            p.end.get_or_insert(ts);
        }
    }

    /// Ancestors from the direct parent upwards.
    pub fn ancestors(&self, id: ProcId) -> Vec<&Proc> {
        let mut out = Vec::new();
        let mut next = self.get(id).and_then(|p| p.parent);
        while let Some(p) = next.and_then(|n| self.get(n)) {
            if out.len() == MAX_DEPTH {
                break;
            }
            out.push(p);
            next = p.parent;
        }
        out
    }

    /// Drops processes that exited long ago, unless a retained process still
    /// needs them as an ancestor.
    pub fn prune(&mut self, now: u64) {
        let mut keep = HashSet::new();
        for p in self.procs.values() {
            if p.end.is_none_or(|end| end + RETENTION_MS >= now) {
                let mut cur = Some(p.id);
                while let Some(id) = cur {
                    if !keep.insert(id) {
                        break;
                    }
                    cur = self.procs.get(&id).and_then(|p| p.parent);
                }
            }
        }
        self.procs.retain(|id, _| keep.contains(id));
        self.by_pid.retain(|_, id| keep.contains(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reused_pid_is_a_different_process() {
        let mut t = ProcessTree::default();
        let word = t.create(100, 1_000, r"C:\winword.exe", "", None);
        t.exit(word, 2_000);
        let calc = t.create(100, 3_000, r"C:\calc.exe", "", None);
        let child = t.create(200, 4_000, r"C:\cmd.exe", "", Some(calc));
        assert_eq!(t.resolve(100, 4_000, None, None), Some(calc));
        let names: Vec<_> = t.ancestors(child).iter().map(|p| p.image.as_str()).collect();
        assert_eq!(names, [r"C:\calc.exe"]);
    }

    #[test]
    fn contradicting_image_means_missed_reuse() {
        let mut t = ProcessTree::default();
        let word = t.create(100, 1_000, r"C:\winword.exe", "", None);
        let other = t.resolve(100, 2_000, Some(r"C:\notepad.exe"), None).unwrap();
        assert_ne!(word, other);
        assert_eq!(t.get(word).unwrap().end, Some(2_000));
    }

    #[test]
    fn exited_process_resolves_only_within_grace() {
        let mut t = ProcessTree::default();
        let p = t.create(100, 1_000, r"C:\a.exe", "", None);
        t.exit(p, 2_000);
        assert_eq!(t.resolve(100, 2_000 + EXIT_GRACE_MS, None, None), Some(p));
        assert_eq!(t.resolve(100, 2_001 + EXIT_GRACE_MS, None, None), None);
        assert_eq!(t.resolve(100, 500, None, None), None);
    }

    #[test]
    fn prune_keeps_ancestors_of_running_processes() {
        let mut t = ProcessTree::default();
        let parent = t.create(1, 0, "parent", "", None);
        let child = t.create(2, 0, "child", "", Some(parent));
        let stale = t.create(3, 0, "stale", "", None);
        t.exit(parent, 10);
        t.exit(stale, 10);
        t.prune(RETENTION_MS * 2);
        assert!(t.get(parent).is_some() && t.get(child).is_some());
        assert!(t.get(stale).is_none());
    }
}
