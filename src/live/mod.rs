//! Live collection from this machine, from two sources: Event Tracing for
//! Windows (ETW), where the kernel reports what programs do, and Windows'
//! event logs. Watches only: needs administrator rights, but no driver.
//!
//! One thread listens to ETW and discards what nobody needs ([`reader`]),
//! another follows the logs ([`logs`]). The caller's thread completes what is
//! left ([`complete`]) and hands it to the detection engine, so slow lookups
//! never hold up the listeners.

mod complete;
mod details;
pub mod etw;
mod kinds;
pub mod logs;
mod reader;
pub mod selftest;
mod signature;
mod windows;

use crate::event::Event;
use crate::sigma::Rule;
use anyhow::{Context, Result};
use complete::Completer;
use details::Clerk;
use etw::{Decoder, Session};
use logs::Logs;
use reader::{Extras, Origin, Reader};
use std::collections::{HashSet, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

const SESSION: &str = "EdrLive";
/// Events waiting for the engine. When full, Windows' own buffers fill up
/// next, and after those it drops events and counts them.
const QUEUE: usize = 50_000;
/// ETW delivers about once a second, the logs at once. Without a wait, a
/// script would be judged before we know the program that runs it.
const LOG_DELAY: Duration = Duration::from_secs(2);

static STOP: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn on_ctrl_c(_: u32) -> i32 {
    STOP.store(true, Relaxed);
    1
}

/// Ends watching as Ctrl+C does.
pub fn request_stop() {
    STOP.store(true, Relaxed);
}

/// What the listener saw, for judging its load.
#[derive(Default)]
struct Counters {
    seen: AtomicU64,
    unnamed: AtomicU64,
    skipped: AtomicU64,
    /// The queue was full since the last look.
    full: AtomicBool,
    /// At the last look, it was, and Windows had begun to drop events.
    dropping: AtomicBool,
}

/// Hands an event over. While the queue is full, Windows keeps the next ones.
fn hand_over(sender: &SyncSender<Event>, event: Event, when_full: impl FnOnce()) {
    // Any other error means that nobody is waiting for events any more.
    if let Err(TrySendError::Full(event)) = sender.try_send(event) {
        when_full();
        sender.send(event).ok();
    }
}

/// Notices when Windows drops events. A full queue alone loses nothing yet.
#[derive(Default)]
struct Losses {
    known: u64,
    looked: Option<Instant>,
}

impl Losses {
    const PAUSE: Duration = Duration::from_millis(200);

    /// Looks every now and then, and tells whether there are more than last
    /// time. Losses from long ago must not count as new.
    fn look(&mut self, count: impl FnOnce() -> u64) -> Option<bool> {
        if self.looked.is_some_and(|t| t.elapsed() < Self::PAUSE) {
            return None;
        }
        self.looked = Some(Instant::now());
        let before = self.known;
        self.known = before.max(count());
        Some(self.known > before)
    }
}

pub use kinds::{gaps, supplies};
pub use windows::{cpu_time, enable_debug_privilege, restrict_to_administrators};

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Summary {
    /// Events Windows delivered, before discarding.
    pub seen: u64,
    /// Events that Windows or we dropped, or left incomplete, because we could
    /// not keep up.
    pub lost: u64,
    /// How many of those are events that Windows dropped, or that we left out
    /// because one program made too many. The others lack a detail.
    pub dropped: [u64; 2],
    /// Registry changes whose key could not be named.
    pub unnamed: u64,
}

impl std::ops::Add for Summary {
    type Output = Summary;

    fn add(self, more: Summary) -> Summary {
        Summary {
            seen: self.seen + more.seen,
            lost: self.lost + more.lost,
            dropped: [0, 1].map(|i| self.dropped[i] + more.dropped[i]),
            unnamed: self.unnamed + more.unnamed,
        }
    }
}

/// Whether rules for these kinds of events need this log.
fn from_log(wanted: &HashSet<String>, service: &str) -> bool {
    wanted.iter().any(|category| !kinds::covers(category) && crate::winlog::feeds(service, category))
}

fn switch_on(session: &Session, extras: Extras) -> io::Result<()> {
    reader::sources(extras).into_iter().try_for_each(|(provider, keywords, ids)| session.enable(provider, keywords, &ids))
}

pub struct Live {
    session: Session,
    extras: Extras,
    events: Receiver<Event>,
    listener: JoinHandle<io::Result<()>>,
    counters: Arc<Counters>,
    losses: Losses,
    completer: Completer,
    pub logs: Logs,
    held: VecDeque<(Instant, Event)>,
}

impl Live {
    /// Starts watching for the given kinds of events.
    pub fn start(wanted: &HashSet<String>) -> Result<Live> {
        let extras = Extras::of(wanted);
        let session = Session::start(SESSION, reader::classic(extras)).map_err(|e| {
            // ERROR_ACCESS_DENIED
            let denied = e.raw_os_error() == Some(5);
            let e = anyhow::Error::from(e);
            if denied {
                e.context("live monitoring needs a terminal that runs as administrator")
            } else {
                e.context("starting the trace session")
            }
        })?;
        // Without this, fewer registry keys can be named. Nothing else fails.
        if let Err(e) = windows::enable_debug_privilege() {
            eprintln!("warning: cannot inspect other accounts' processes: {e}");
        }
        switch_on(&session, extras).context("switching a provider on")?;
        // SAFETY: the handler only sets a flag.
        unsafe { SetConsoleCtrlHandler(Some(on_ctrl_c), 1) };

        let (sender, events) = sync_channel(QUEUE);
        let counters = Arc::new(Counters::default());
        let shared = Arc::clone(&counters);
        let listener = std::thread::spawn(move || {
            let mut decoder = Decoder::default();
            let mut reader = Reader::new(std::process::id(), extras, windows::open_keys);
            Session::listen(SESSION, |record| {
                shared.seen.fetch_add(1, Relaxed);
                let from = Origin {
                    provider: record.provider(),
                    id: record.id(),
                    opcode: record.opcode(),
                    pid: record.pid(),
                    ts: record.ts(),
                };
                let Some(fields) = decoder.fields(record) else { return };
                if let Some(event) = reader.read(from, &fields) {
                    hand_over(&sender, event, || {
                        shared.full.store(true, Relaxed);
                        if shared.dropping.load(Relaxed) {
                            reader.falling_behind(from.ts);
                        }
                    });
                }
                shared.unnamed.store(reader.unnamed, Relaxed);
                shared.skipped.store(reader.skipped, Relaxed);
            })
        });
        let logs = Logs::start(|service| from_log(wanted, service), kinds::covers)?;
        Ok(Live {
            session,
            extras,
            events,
            listener,
            counters,
            losses: Losses::default(),
            completer: Completer::new(extras.image_load.then(Clerk::start)),
            logs,
            held: VecDeque::new(),
        })
    }

    /// The next event, or `None` if none came within a moment or the user
    /// asked to stop; see [`Live::stopping`].
    pub fn wait(&mut self) -> Option<Event> {
        if let Some(more) = self.losses.look(|| self.session.lost()) {
            let full = self.counters.full.swap(false, Relaxed);
            self.counters.dropping.store(full && more, Relaxed);
            self.completer.hurry = full;
        }
        // Complete already, and judged once. Only some rule needed more.
        if let Some(event) = self.completer.answered() {
            return Some(event);
        }
        self.held.extend(self.logs.records.try_iter());
        if self.held.front().is_some_and(|(arrived, _)| arrived.elapsed() > LOG_DELAY) {
            let (_, mut event) = self.held.pop_front()?;
            // In a raw log record, field names can mean something else.
            if !event.category.starts_with("service:") {
                self.completer.complete(&mut event);
            }
            return Some(event);
        }
        let mut event = match self.events.recv_timeout(Duration::from_millis(250)) {
            Ok(event) => event,
            Err(RecvTimeoutError::Timeout) => return None,
            Err(RecvTimeoutError::Disconnected) => {
                STOP.store(true, Relaxed);
                return None;
            }
        };
        self.completer.complete(&mut event);
        Some(event)
    }

    /// Whether this PC, as it is set up now, gives a rule's category any data.
    pub fn supplies(&self, category: &str) -> bool {
        supplies(category) || self.logs.supplies(category)
    }

    /// Whether that data is enough for the rule to fire.
    pub fn feeds(&self, rule: &Rule) -> bool {
        rule.categories().into_iter().any(|category| {
            gaps(category).is_some_and(|gaps| rule.can_fire(gaps)) || self.logs.supplies(category)
        })
    }

    /// Looks up details of an event that a rule asks for. Tells whether there
    /// is more to judge by than before.
    pub fn look_closer(&mut self, event: &mut Event) -> bool {
        self.completer.look_closer(event)
    }

    /// Switches on again what may have been switched off from outside. Anyone
    /// with administrator rights can do that to a running session, and it stays
    /// silent then, without an end that we would notice.
    pub fn insist(&self) -> io::Result<()> {
        switch_on(&self.session, self.extras)
    }

    /// Changes whenever other event logs than before can be read.
    pub fn log_changes(&self) -> usize {
        self.logs.changes()
    }

    /// Follows the event logs that these kinds of events come from as well.
    pub fn want(&self, wanted: &HashSet<String>) {
        self.logs.want(|service| from_log(wanted, service));
    }

    /// Whether starting anew would deliver more of these kinds of events.
    pub fn lacks(&self, wanted: &HashSet<String>) -> bool {
        !self.extras.cover(Extras::of(wanted))
    }

    /// Whether Ctrl+C was pressed or the session was ended from outside.
    pub fn stopping(&self) -> bool {
        STOP.load(Relaxed)
    }

    pub fn summary(&self) -> Summary {
        let dropped = [self.session.lost(), self.counters.skipped.load(Relaxed)];
        Summary {
            seen: self.counters.seen.load(Relaxed),
            lost: dropped.iter().sum::<u64>() + self.completer.skipped(),
            dropped,
            unnamed: self.counters.unnamed.load(Relaxed),
        }
    }

    /// Stops watching. Events still queued are dropped.
    pub fn stop(self) -> Result<Summary> {
        let summary = self.summary();
        drop(self.session);
        drop(self.events);
        self.logs.stop();
        match self.listener.join() {
            Ok(result) => result.context("listening for events")?,
            Err(_) => anyhow::bail!("the listener crashed"),
        }
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_queue_loses_nothing() {
        let (sender, events) = sync_channel(10);
        let full = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&full);
        let listener = std::thread::spawn(move || {
            for i in 0..100 {
                let event = serde_json::from_value(serde_json::json!({"ts": i, "category": "x"})).unwrap();
                hand_over(&sender, event, || {
                    seen.fetch_add(1, Relaxed);
                });
            }
        });
        while full.load(Relaxed) == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(full.load(Relaxed), 1, "it waits");
        assert!(events.iter().map(|e| e.ts).eq(0..100));
        listener.join().unwrap();
    }

    #[test]
    fn only_new_losses_count() {
        let mut losses = Losses::default();
        assert_eq!(losses.look(|| 0), Some(false));
        assert_eq!(losses.look(|| panic!("asked again too soon")), None);
        let mut later = |count| {
            losses.looked = None;
            losses.look(|| count).unwrap()
        };
        assert_eq!([5, 5, 0, 5, 6].map(&mut later), [true, false, false, false, true]);
    }
}
