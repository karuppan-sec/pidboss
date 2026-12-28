//! What a library's file says about itself and who signed it, for the few
//! events where a rule needs to know.

use super::signature::Signature;
use super::windows::{Facts, VersionInfo, VERSION_FIELDS};
use crate::event::{Event, Gaps};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{channel, sync_channel, Receiver, SyncSender};
use std::sync::Arc;

/// Events that wait for an answer.
const QUEUE: usize = 5_000;
/// Signed in a catalog, and part of every Windows.
const SIGNED: &str = r"C:\Windows\System32\msimg32.dll";

pub fn describe(e: &mut Event, info: &VersionInfo) {
    for (field, _) in VERSION_FIELDS {
        let text = info.iter().find(|(name, _)| *name == field).map_or("-", |(_, text)| text);
        e.fields.insert(field.into(), text.into());
    }
    e.gaps = e.gaps.without(Gaps::VERSION);
}

fn sign(e: &mut Event, signature: &Signature) {
    for (field, text) in [
        ("Signed", if signature.is_valid() { "true" } else { "false" }),
        ("Signature", &signature.signer),
        ("SignatureStatus", signature.status),
    ] {
        e.fields.insert(field.into(), text.into());
    }
    e.gaps = e.gaps.without(Gaps::SIGNATURE);
}

/// Looks things up on a thread of its own, so that nobody waits meanwhile. The
/// first signature after a start alone can take Windows several seconds.
pub struct Clerk {
    questions: SyncSender<(Event, bool)>,
    answers: Receiver<Event>,
    /// Questions that were never answered.
    refused: Arc<AtomicU64>,
}

impl Clerk {
    pub fn start() -> Clerk {
        let (questions, todo) = sync_channel::<(Event, bool)>(QUEUE);
        let (sender, answers) = channel();
        let refused = Arc::new(AtomicU64::new(0));
        let missed = Arc::clone(&refused);
        std::thread::spawn(move || {
            let (mut versions, mut signatures) = (Facts::<VersionInfo>::default(), Facts::default());
            // Outside the limits for slow answers, which this would use up.
            <Option<Signature> as super::windows::Fact>::learn(SIGNED);
            for (mut e, near) in todo {
                let Some(path) = e.text("ImageLoaded").map(|p| p.into_owned()) else { continue };
                let learnt = if e.gaps.has(Gaps::VERSION) {
                    versions.get(&path, near).map(|info| describe(&mut e, info))
                } else {
                    signatures.get(&path, near).and_then(Option::as_ref).map(|s| sign(&mut e, s))
                };
                match learnt {
                    Some(()) if sender.send(e).is_err() => return,
                    Some(()) => {}
                    None => _ = missed.fetch_add(1, Relaxed),
                }
            }
        });
        Clerk { questions, answers, refused }
    }

    /// `near` says that the file is on a disk of this PC.
    pub fn ask(&self, e: &Event, near: bool) {
        if self.questions.try_send((e.clone(), near)).is_err() {
            self.refused.fetch_add(1, Relaxed);
        }
    }

    pub fn answer(&self) -> Option<Event> {
        self.answers.try_recv().ok()
    }

    pub fn refused(&self) -> u64 {
        self.refused.load(Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::{Duration, Instant};

    #[test]
    fn answers_come_later_and_one_at_a_time() {
        let clerk = Clerk::start();
        let load = |path: &str| {
            let mut e: Event =
                serde_json::from_value(json!({ "ts": 1, "category": "image_load", "ImageLoaded": path })).unwrap();
            e.gaps = Gaps::VERSION.with(Gaps::SIGNATURE).with(Gaps::HASHES);
            e
        };
        let wait = || {
            let start = Instant::now();
            loop {
                match clerk.answer() {
                    Some(e) => return e,
                    None if start.elapsed() > Duration::from_secs(60) => panic!("no answer"),
                    None => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        };
        clerk.ask(&load(r"C:\no\such\file.dll"), true);
        clerk.ask(&load(SIGNED), true);
        let first = wait();
        assert_eq!(first.text("OriginalFileName").as_deref(), Some("gdiext"));
        assert!(first.gaps.hide("Signed") && !first.gaps.hide("Company"));
        clerk.ask(&first, true);
        let second = wait();
        assert_eq!(second.text("Signed").as_deref(), Some("true"));
        assert_eq!(second.text("SignatureStatus").as_deref(), Some("Valid"));
        assert_eq!(second.gaps, Gaps::HASHES);
        assert_eq!(clerk.refused(), 1, "a file that is gone");
    }
}
