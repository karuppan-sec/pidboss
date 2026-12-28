//! Keeps the sensor running, also against someone with administrator rights
//! who wants it gone. Three helpers look after each other:
//!
//! - the sensor looks after the guard,
//! - the guard, a second and very small service, looks after the sensor, both
//!   services' records in Windows, and the check ([`task`]),
//! - the check, which Windows starts afresh every minute, looks after both.
//!
//! None of this is a wall. An administrator can take every step it takes, one
//! by one, faster than we react if they know the order. It makes that hard to
//! do by accident or with ordinary tools, and hard to do without being told on:
//! whatever one of the three finds, it repairs and reports. If Sysmon runs here,
//! it can say who it was; see [`witness`].

mod health;
mod keeper;
pub mod permit;
mod registry;
mod settings;
pub(crate) use settings::protect;
pub mod task;
pub mod witness;

use crate::engine::{Alert, Kind};
use crate::live;
use crate::report::{Membership, Reporter};
use crate::service::{self, Part};
use crate::sigma::Level;
use anyhow::Result;
use keeper::Keeper;
use permit::Permit;
use registry::Key;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::ptr::null;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Registry::KEY_READ;
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};

/// What our services understand beside the usual: a question whether they are
/// well, news from the server about whether they may be stopped, and that the
/// check ran. Windows itself carries these, so nobody can answer in their place.
pub const WELL: u32 = 200;
pub const NEWS: u32 = 201;
pub const CHECKED: u32 = 202;

const LOOK: Duration = Duration::from_secs(1);
const SOON: Duration = Duration::from_millis(250);
/// Even without a sign of change, everything is compared this often.
const COMPARE: Duration = Duration::from_secs(60);
/// The same trouble is told once in this time, however often it is repaired.
const TELL: Duration = Duration::from_secs(10 * 60);
/// Repairs without a pause. Whoever keeps breaking things must not be able to
/// have us use up the processor.
const BRISK: u32 = 40;
/// More checks than this in a minute are too many: some program opens us all
/// the time. Then the check does not listen to Sysmon for a while.
const MANY: u32 = 20;
const DEAF: Duration = Duration::from_secs(10 * 60);
/// How old the sensor's last sign of life may be: that its main part went
/// round, and that it saw any program start. The check starts every minute.
const ROUND: Duration = Duration::from_secs(120);
const BLIND: Duration = Duration::from_secs(150);

/// An event that a thread can wait for. It resets once someone has seen it.
pub struct Signal(HANDLE);

// SAFETY: Windows lets any thread use an event.
unsafe impl Send for Signal {}
unsafe impl Sync for Signal {}

impl Signal {
    pub fn new() -> io::Result<Signal> {
        // SAFETY: no pointers but null ones; the result is checked.
        let raw = unsafe { CreateEventW(null(), 0, 0, null()) };
        if raw.is_null() { Err(io::Error::last_os_error()) } else { Ok(Signal(raw)) }
    }

    pub fn give(&self) {
        // SAFETY: we own the event.
        unsafe { SetEvent(self.0) };
    }
}

impl Drop for Signal {
    fn drop(&mut self) {
        // SAFETY: we own the event.
        unsafe { CloseHandle(self.0) };
    }
}

/// Something that would keep PIDboss from watching. All of it gets repaired,
/// but for Sysmon, which is not ours.
#[derive(Debug, Clone, PartialEq)]
pub enum Harm {
    Ended(Part, Option<u32>),
    /// It ended by itself, because it could not do its work any more.
    GaveUp(Part),
    Frozen(Part),
    /// It runs, but does not do its work.
    Stuck(Part),
    Removed(Part),
    Changed(Part, Vec<String>),
    File(Part),
    /// Windows was to start another program in its place.
    Barred(Part),
    Check(&'static str),
    Scheduler(Vec<String>),
    Witness,
}

/// What the portal gets to read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tale {
    ts: u64,
    grave: bool,
    line: String,
    /// Who Sysmon saw reach for us just before.
    #[serde(default)]
    seen: Option<String>,
}

const TAMPERING: &str = "sensor-tampering";
const TAMPERING_TITLE: &str = "Someone tried to switch off PIDboss";
const CRASH: &str = "sensor-ended";
const CRASH_TITLE: &str = "PIDboss ended unexpectedly and was started again";

impl Harm {
    fn tell(&self) -> Tale {
        let crash = |code: u32| code == 101 || code >= 0xC000_0000;
        let grave = !matches!(self, Harm::Ended(_, Some(code)) if crash(*code)) && !matches!(self, Harm::Ended(_, None));
        let line = match self {
            Harm::Ended(part, Some(code)) if crash(*code) => format!("The {part} crashed (code {code:#x}). It was started again."),
            Harm::Ended(part, Some(code)) => format!("Someone ended the {part} (code {code}). It was started again."),
            Harm::Ended(part, None) => format!("The {part} had ended, nobody saw how. It was started again."),
            Harm::GaveUp(part) => format!("The {part} was cut off from what Windows reports, or could not start. It was started again."),
            Harm::Frozen(part) => format!("Someone froze the {part}. It was woken up."),
            Harm::Stuck(part) => format!("The {part} ran but did not do its work any more. It was started afresh."),
            Harm::Removed(part) => format!("Someone had Windows delete the service of the {part}. It was made anew."),
            Harm::Changed(part, what) => format!("Someone changed the service of the {part}: {}. It was put back.", what.join("; ")),
            Harm::File(part) => format!("The program of the {part} was missing or replaced. It was put back."),
            Harm::Barred(part) => format!("Windows was told to start another program in place of the {part}. That was undone."),
            Harm::Check(what) => format!("The check that Windows makes every minute was {what}. It was put back."),
            Harm::Witness => "Sysmon, which records who reaches for PIDboss, was stopped or removed. PIDboss itself still runs.".into(),
            Harm::Scheduler(what) => format!("Windows' Task Scheduler does not work: {}. It was switched on again.", what.join("; ")),
        };
        Tale { ts: SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as u64), grave, line, seen: None }
    }

    /// With what Sysmon knows about it.
    fn recount(&self) -> Tale {
        let mut tale = self.tell();
        if let Harm::Ended(part, _) | Harm::Frozen(part) | Harm::Stuck(part) = self {
            tale.seen = witness::saw(*part);
        }
        // Nobody of us saw how it ended, but Sysmon knows of someone who could.
        tale.grave |= tale.seen.is_some() && matches!(self, Harm::Ended(_, None));
        tale
    }

    /// The same for each repeat.
    fn key(&self) -> String {
        match self {
            Harm::Ended(part, _) => format!("ended {part}"),
            other => format!("{other:?}"),
        }
    }
}

impl From<Tale> for Alert {
    fn from(tale: Tale) -> Alert {
        let (id, title, level) = match tale.grave {
            true => (TAMPERING, TAMPERING_TITLE, Level::High),
            false => (CRASH, CRASH_TITLE, Level::Medium),
        };
        Alert {
            ts: tale.ts,
            kind: Kind::Behavior,
            rule_id: id.into(),
            title: title.into(),
            level,
            tags: vec!["attack.defense-evasion".into(), "attack.t1562.001".into()],
            author: None,
            pid: None,
            image: String::new(),
            command_line: String::new(),
            tree: None,
            process: None,
            lineage: Vec::new(),
            record: vec![tale.line.clone()],
            why: [Some(tale.line), tale.seen].into_iter().flatten().collect(),
            quiet: false,
        }
    }
}

/// Keeps repeats from filling the portal.
#[derive(Default)]
struct Teller {
    told: HashMap<String, Instant>,
}

impl Teller {
    fn tell(&mut self, harm: &Harm) -> Option<Tale> {
        self.told.retain(|_, t| t.elapsed() < TELL);
        if self.told.contains_key(&harm.key()) {
            return None;
        }
        self.told.insert(harm.key(), Instant::now());
        let tale = harm.recount();
        eprintln!("{} {} {}", jiff::Zoned::now(), tale.line, tale.seen.as_deref().unwrap_or(""));
        Some(tale)
    }
}

// --- signs of life

static BORN: OnceLock<Instant> = OnceLock::new();
/// When the main part last went round, and when it last saw a program start,
/// in milliseconds since this program started.
static TURN: AtomicU64 = AtomicU64::new(0);
static START: AtomicU64 = AtomicU64::new(0);
static REPAIRS: AtomicU64 = AtomicU64::new(0);
/// How often the check ran since we last counted.
static CHECKS: AtomicU32 = AtomicU32::new(0);
/// Whether this PC has a guard at all.
static GUARDED: AtomicBool = AtomicBool::new(false);
static ENDING: AtomicBool = AtomicBool::new(false);
static WAKE: Mutex<Option<std::sync::Arc<Signal>>> = Mutex::new(None);

fn age(of: &AtomicU64) -> Duration {
    let born = BORN.get_or_init(Instant::now);
    born.elapsed().saturating_sub(Duration::from_millis(of.load(Relaxed)))
}

fn mark(what: &AtomicU64) {
    what.store(BORN.get_or_init(Instant::now).elapsed().as_millis() as u64, Relaxed);
}

/// The main part of this program does its work.
pub fn went_round() {
    mark(&TURN);
}

/// The sensor saw a program start, so Windows still tells it.
pub fn saw_a_start() {
    mark(&START);
}

/// The check looked after us.
pub fn was_checked() {
    CHECKS.fetch_add(1, Relaxed);
}

pub fn is_well(part: Part) -> bool {
    age(&TURN) < ROUND && (part == Part::Guard || age(&START) < BLIND)
}

pub fn may_stop() -> bool {
    permit::now().may_stop()
}

/// For the portal. Nothing if this PC has no guard.
pub fn status() -> Value {
    if !GUARDED.load(Relaxed) {
        return Value::Null;
    }
    json!({ "locked": !may_stop(), "repairs": REPAIRS.load(Relaxed), "witness": witness::here() })
}

/// The service is to stop, or Windows shuts down. Nothing gets started again.
pub fn request_stop() {
    ENDING.store(true, Relaxed);
    if let Some(wake) = &*WAKE.lock().unwrap_or_else(|e| e.into_inner()) {
        wake.give();
    }
}

fn ending() -> bool {
    ENDING.load(Relaxed)
}

// --- the services

/// Files that must stay as they are while one of us runs.
fn hold_files() -> Vec<std::fs::File> {
    let member = Membership::default_path();
    let files = Part::BOTH.map(Part::program).into_iter().chain([member]);
    files
        .filter_map(|path| keeper::hold(&path).inspect_err(|e| eprintln!("warning: {} is not held: {e}", path.display())).ok())
        .collect()
}

/// In the sensor: has it looked after the guard. What that finds comes back
/// through the channel.
pub fn begin(member: Membership) -> Receiver<Alert> {
    GUARDED.store(true, Relaxed);
    let (sender, alerts) = channel();
    permit::follow(member, |_| service::report_running());
    std::thread::spawn(move || {
        let _held = hold_files();
        let (mut keeper, mut teller) = (Keeper::new(Part::Guard), Teller::default());
        let mut trouble = Trouble::default();
        while !ending() {
            let mut harms = Vec::new();
            trouble.note(keeper.look(&mut || !may_stop(), &mut harms));
            REPAIRS.fetch_add(harms.len() as u64, Relaxed);
            for tale in harms.iter().filter_map(|h| teller.tell(h)) {
                sender.send(tale.into()).ok();
            }
            keeper::wait(keeper.process(), &[], if keeper.suspicious() { SOON } else { LOOK });
            pace(harms.len() as u32);
        }
    });
    alerts
}

/// A process that has ended ends every wait at once, so there has to be some
/// pause until Windows and we have dealt with that.
fn pace(repairs: u32) {
    std::thread::sleep(Duration::from_millis(if repairs > 0 { 50 } else { 20 }));
}

/// Says once what does not work, and once that it does again.
#[derive(Default)]
struct Trouble(Option<String>);

impl Trouble {
    fn note(&mut self, result: Result<()>) {
        let new = result.err().map(|e| format!("{e:#}"));
        if new != self.0 {
            match &new {
                Some(e) => eprintln!("warning: {} {e}", jiff::Zoned::now()),
                None => eprintln!("{} the trouble is over", jiff::Zoned::now()),
            }
            self.0 = new;
        }
    }
}

/// A place in the registry that is watched for changes.
struct Watched {
    path: String,
    key: Option<Key>,
    changed: Signal,
}

impl Watched {
    fn new(path: String) -> io::Result<Watched> {
        let mut new = Watched { path, key: None, changed: Signal::new()? };
        new.arm();
        Ok(new)
    }

    /// Windows tells of one change. After that, it has to be asked again.
    fn arm(&mut self) {
        self.key = Key::open(&self.path, KEY_READ).ok().flatten();
        if let Some(key) = &self.key {
            key.tell_change(self.changed.0).ok();
        }
    }
}

/// The guard's whole work, until it is to stop.
pub fn run(member: Membership) -> Result<()> {
    GUARDED.store(true, Relaxed);
    let wake = std::sync::Arc::new(Signal::new()?);
    *WAKE.lock().unwrap_or_else(|e| e.into_inner()) = Some(wake.clone());
    if let Err(e) = live::enable_debug_privilege() {
        eprintln!("warning: {e}");
    }
    let reporter = Reporter::start_as("guard", member.clone(), None)?;
    let turned = wake.clone();
    permit::follow(member, move |_| {
        service::report_running();
        turned.give();
    });
    let _held = hold_files();
    let untold = Tales::take();
    untold.into_iter().for_each(|tale| reporter.alert(&tale.into()));
    let mut trouble = Trouble::default();
    trouble.note(Part::BOTH.into_iter().try_for_each(settings::close).map_err(Into::into));
    // Whatever is there may come from an older version.
    trouble.note(task::create(true, &[]));
    witness::note(Part::Guard, std::process::id());
    let mut guard = Guard {
        keeper: Keeper::new(Part::Sensor),
        teller: Teller::default(),
        record: task::Record::read(),
        watched: [settings::key(Part::Sensor), settings::key(Part::Guard), settings::BARRED.to_string()]
            .into_iter()
            .chain(task::keys())
            .map(Watched::new)
            .collect::<io::Result<_>>()?,
        compared: None,
        locked: true,
        sysmon: Sight { there: witness::here(), missed: None },
        listens: Vec::new(),
        counted: Instant::now(),
        deaf: None,
        canary: None,
        repairs: (Instant::now(), 0),
        trouble,
        other_trouble: Trouble::default(),
    };
    while !ending() {
        went_round();
        let harms = guard.turn();
        REPAIRS.fetch_add(harms.len() as u64, Relaxed);
        for tale in harms.iter().filter_map(|h| guard.teller.tell(h)) {
            reporter.alert(&tale.into());
        }
        reporter.status(json!({ "repairs": REPAIRS.load(Relaxed) }));
        if harms.contains(&Harm::Removed(Part::Guard)) {
            // Nobody can make a service anew that still runs. The sensor will.
            reporter.finish();
            std::process::exit(1);
        }
        guard.rest(&wake, harms.len() as u32);
    }
    reporter.finish();
    Ok(())
}

/// Whether Sysmon was here at our last look, and since when it is missing.
struct Sight {
    there: bool,
    missed: Option<Instant>,
}

impl Sight {
    /// Sysmon may come later than we do, both when it is installed and when
    /// the PC starts. If it goes, it has a while to come back from an update.
    /// Tells once that it did not.
    fn look(&mut self, here: bool, patience: Duration) -> bool {
        let gone = !here && self.there && self.missed.get_or_insert_with(Instant::now).elapsed() > patience;
        if here || gone {
            *self = Sight { there: here, missed: None };
        }
        gone
    }

    /// While we could be stopped, Sysmon could be removed as well. That is no
    /// news, unless it was missing before.
    fn excuse(&mut self, here: bool) {
        self.there = here || (self.there && self.missed.is_some());
    }

    fn works(&self) -> bool {
        self.there && self.missed.is_none()
    }
}

struct Guard {
    keeper: Keeper,
    teller: Teller,
    /// The check as Windows had it on record when we made it.
    record: Option<task::Record>,
    watched: Vec<Watched>,
    compared: Option<Instant>,
    /// What we last set up: services that may be stopped, or not.
    locked: bool,
    sysmon: Sight,
    /// About which of our processes Sysmon should set off the check.
    listens: Vec<u32>,
    /// Since when checks are counted, and since when there were too many.
    counted: Instant,
    deaf: Option<Instant>,
    /// When we started a program to see whether the sensor sees it.
    canary: Option<Instant>,
    repairs: (Instant, u32),
    trouble: Trouble,
    other_trouble: Trouble,
}

impl Guard {
    fn turn(&mut self) -> Vec<Harm> {
        let mut harms = Vec::new();
        let locked = !may_stop();
        if locked != self.locked {
            let turned = self.set_up(locked);
            self.other_trouble.note(turned);
        }
        if locked && self.compared.is_none_or(|t| t.elapsed() > COMPARE) {
            self.compared = Some(Instant::now());
            // Before looking, so that a change in between is noticed, too.
            self.watched.iter_mut().for_each(Watched::arm);
            let compared = self.compare(&mut harms);
            self.other_trouble.note(compared);
        }
        let looked = self.keeper.look(&mut || !may_stop(), &mut harms);
        self.trouble.note(looked);
        self.count_checks();
        // A new process of the sensor. If Windows refuses, it is not asked all the time.
        if self.listens != self.to_hear(locked) && self.compared.is_some_and(|t| t.elapsed() > LOOK * 5) {
            self.compared = None;
        }
        // It says that it sees no programs start. Perhaps none did.
        if locked && self.keeper.unwell() > Duration::from_secs(15) && self.canary.is_none_or(|t| t.elapsed() > COMPARE) {
            self.canary = Some(Instant::now());
            std::process::Command::new(Part::Guard.program()).arg("--help").output().ok();
        }
        harms
    }

    /// After the server has locked or opened us. Nobody else changed anything.
    fn set_up(&mut self, locked: bool) -> Result<()> {
        self.locked = locked;
        self.compared = None;
        if locked {
            self.sysmon.excuse(witness::here());
        }
        for part in Part::BOTH {
            if locked {
                settings::mend(part)?;
            } else {
                service::protect(part, false)?;
            }
        }
        self.set_check(locked)
    }

    fn set_check(&mut self, locked: bool) -> Result<()> {
        let listens = self.to_hear(locked);
        task::create(locked, &listens)?;
        self.listens = listens;
        self.record = task::Record::read();
        Ok(())
    }

    /// The processes about which Sysmon should set off the check: ours as they
    /// run now. None if we may be stopped, because then nobody does harm.
    fn to_hear(&self, locked: bool) -> Vec<u32> {
        if !locked || !self.sysmon.works() || self.deaf.is_some_and(|t| t.elapsed() < DEAF) {
            return Vec::new();
        }
        Part::BOTH.into_iter().filter_map(|part| witness::processes(part).pop()).collect()
    }

    fn count_checks(&mut self) {
        if CHECKS.load(Relaxed) > MANY && self.deaf.is_none_or(|t| t.elapsed() > DEAF) {
            eprintln!("{} Some program opens PIDboss all the time. For 10 minutes, Sysmon does not set off the check.", jiff::Zoned::now());
            self.deaf = Some(Instant::now());
        }
        if self.counted.elapsed() > COMPARE {
            self.counted = Instant::now();
            CHECKS.store(0, Relaxed);
        }
    }

    fn compare(&mut self, harms: &mut Vec<Harm>) -> Result<()> {
        if self.sysmon.look(witness::here(), COMPARE / 2) {
            harms.push(Harm::Witness);
        }
        for part in Part::BOTH {
            // If it is gone altogether, the keeper sees that.
            let Some(faults) = settings::faults(part)? else { continue };
            if faults.doomed {
                harms.push(Harm::Removed(part));
                if part == Part::Sensor {
                    self.keeper.renew()?;
                }
            } else if !faults.none() {
                harms.push(Harm::Changed(part, settings::mend(part)?));
            }
        }
        harms.extend(settings::unbar()?.into_iter().map(Harm::Barred));
        let wrong = task::mend_scheduler()?;
        if !wrong.is_empty() {
            harms.push(Harm::Scheduler(wrong));
        }
        let there = task::Record::read();
        if there.is_none() || there != self.record {
            harms.push(Harm::Check(if there.is_none() { "deleted" } else { "changed" }));
            self.set_check(true)?;
        }
        if self.listens != self.to_hear(true) {
            self.set_check(true)?;
        }
        Ok(())
    }

    fn rest(&mut self, wake: &Signal, repairs: u32) {
        let mut signals = vec![wake];
        signals.extend(self.watched.iter().map(|w| &w.changed));
        let patience = if self.keeper.suspicious() { SOON } else { LOOK };
        let came = keeper::wait(self.keeper.process(), &signals, patience);
        if came[1..].contains(&true) {
            self.compared = None;
        }
        if self.repairs.0.elapsed() > Duration::from_secs(60) {
            self.repairs = (Instant::now(), 0);
        }
        self.repairs.1 += repairs;
        if self.repairs.1 > BRISK {
            std::thread::sleep(Duration::from_millis(500));
        }
        if self.keeper.process().is_some_and(|p| p.ended().is_some()) {
            pace(0);
        }
    }
}

// --- the check

/// Looks after both services once. Returns what was wrong.
pub fn check(member: Option<Membership>) -> Result<Vec<Tale>> {
    // Whoever starts the PC in safe mode wants to get at things.
    live::enable_debug_privilege().ok();
    let mut answer: Option<Permit> = None;
    let mut locked = || {
        let ask = || member.as_ref().and_then(|m| permit::ask(m, Duration::from_secs(4)).ok()).unwrap_or(Permit::Locked);
        !answer.get_or_insert_with(ask).may_stop()
    };
    let mut harms = Vec::new();
    // The guard first: it repairs more than this does.
    for part in [Part::Guard, Part::Sensor] {
        let mut keeper = Keeper::new(part);
        for _ in 0..3 {
            if let Err(e) = keeper.look(&mut locked, &mut harms) {
                eprintln!("warning: {part}: {e:#}");
            }
            if !keeper.suspicious() {
                break;
            }
            std::thread::sleep(SOON);
        }
    }
    let tales: Vec<Tale> = harms.iter().map(Harm::recount).collect();
    let told = report(member, &tales);
    // Last, because a frozen guard would keep us waiting.
    service::control(Part::Guard, CHECKED).ok();
    told.map(|()| tales)
}

fn report(member: Option<Membership>, tales: &[Tale]) -> Result<()> {
    if let (Some(member), false) = (member, tales.is_empty()) {
        let reporter = Reporter::start_as("check", member, None)?;
        tales.iter().cloned().for_each(|tale| reporter.alert(&tale.into()));
        if reporter.finish() > 0 {
            Tales::leave(tales)?;
        }
    }
    Ok(())
}

impl Tale {
    pub fn line(&self) -> &str {
        &self.line
    }
}

/// What the check could not tell the server. The guard does that later.
struct Tales;

impl Tales {
    const MOST: usize = 50;

    fn file() -> PathBuf {
        Membership::default_path().with_file_name("untold.json")
    }

    fn take() -> Vec<Tale> {
        let known = std::fs::read(Self::file()).ok().and_then(|text| serde_json::from_slice(&text).ok());
        std::fs::remove_file(Self::file()).ok();
        known.unwrap_or_default()
    }

    fn leave(new: &[Tale]) -> Result<()> {
        let mut all = Self::take();
        all.extend(new.iter().cloned());
        let from = all.len().saturating_sub(Self::MOST);
        std::fs::write(Self::file(), serde_json::to_vec(&all[from..])?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_are_repaired_but_told_once() {
        let mut teller = Teller::default();
        assert!(teller.tell(&Harm::Ended(Part::Sensor, Some(1))).is_some());
        assert!(teller.tell(&Harm::Ended(Part::Sensor, Some(2))).is_none(), "another code is no news");
        assert!(teller.tell(&Harm::Ended(Part::Guard, Some(1))).is_some());
        assert!(teller.tell(&Harm::Frozen(Part::Sensor)).is_some());
        assert!(teller.tell(&Harm::Frozen(Part::Sensor)).is_none());
    }

    #[test]
    fn a_crash_is_not_called_an_attack() {
        for (harm, grave) in [
            (Harm::Ended(Part::Sensor, Some(101)), false),
            (Harm::Ended(Part::Sensor, Some(0xC000_0005)), false),
            (Harm::Ended(Part::Sensor, None), false),
            (Harm::Ended(Part::Sensor, Some(1)), true),
            (Harm::Frozen(Part::Guard), true),
        ] {
            let alert = Alert::from(harm.tell());
            assert_eq!(alert.rule_id == TAMPERING, grave, "{harm:?}");
        }
    }

    #[test]
    fn the_portal_reads_who_it_was() {
        let mut tale = Harm::Frozen(Part::Sensor).tell();
        assert_eq!(Alert::from(tale.clone()).why.len(), 1);
        tale.seen = Some("Sysmon saw x.exe".into());
        let kept: Tale = serde_json::from_value(serde_json::to_value(&tale).unwrap()).unwrap();
        assert_eq!(Alert::from(kept).why, ["Someone froze the sensor. It was woken up.", "Sysmon saw x.exe"]);
        // Written down by a version that did not know Sysmon.
        let old: Tale = serde_json::from_value(json!({ "ts": 1, "grave": true, "line": "x" })).unwrap();
        assert_eq!(old.seen, None);
    }

    #[test]
    fn the_check_cannot_be_kept_running_by_sysmon() {
        let mut guard = Guard {
            keeper: Keeper::new(Part::Sensor),
            teller: Teller::default(),
            record: None,
            watched: Vec::new(),
            compared: None,
            locked: true,
            sysmon: Sight { there: true, missed: None },
            listens: Vec::new(),
            counted: Instant::now(),
            deaf: None,
            canary: None,
            repairs: (Instant::now(), 0),
            trouble: Trouble::default(),
            other_trouble: Trouble::default(),
        };
        witness::note(Part::Guard, 4711);
        assert!(guard.to_hear(true).contains(&4711));
        assert!(guard.to_hear(false).is_empty(), "whoever may stop us does no harm");
        (0..MANY).for_each(|_| was_checked());
        guard.count_checks();
        assert!(!guard.to_hear(true).is_empty(), "a busy minute");
        was_checked();
        guard.count_checks();
        assert!(guard.to_hear(true).is_empty(), "some program opens us all the time");
        guard.deaf = Instant::now().checked_sub(DEAF);
        guard.counted = Instant::now().checked_sub(COMPARE * 2).unwrap();
        guard.count_checks();
        assert_eq!(CHECKS.load(Relaxed), 0, "counted anew");
        guard.deaf = None;
        guard.sysmon.there = false;
        assert!(guard.to_hear(true).is_empty(), "no Sysmon here");
    }

    #[test]
    fn a_missing_sysmon_is_told_once() {
        let (soon, never) = (Duration::ZERO, Duration::from_secs(3600));
        let mut sysmon = Sight { there: false, missed: None };
        assert!(!sysmon.look(false, soon) && !sysmon.works(), "it never was here");
        assert!(!sysmon.look(true, never) && sysmon.works());
        // An update takes it away for a moment.
        assert!(!sysmon.look(false, never) && !sysmon.works());
        assert!(!sysmon.look(true, never) && sysmon.works());
        // Whatever we set up anew meanwhile, it is still missed.
        sysmon.look(false, never);
        sysmon.excuse(false);
        assert!(sysmon.look(false, soon), "gone for good");
        assert!(!sysmon.look(false, soon), "told already");
        // Removed while the portal allowed it.
        sysmon.look(true, never);
        sysmon.excuse(false);
        assert!(!sysmon.look(false, soon));
    }

    #[test]
    fn a_program_that_does_nothing_is_not_well() {
        went_round();
        assert!(is_well(Part::Guard));
        saw_a_start();
        assert!(is_well(Part::Sensor));
    }
}
