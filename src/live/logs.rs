//! Follows Windows' event logs as records are written.

use super::windows::wide;
use crate::event::Event;
use crate::winlog;
use anyhow::{Context, Result};
use std::io;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::EventLog::*;
use windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE;
use windows_sys::Win32::System::Threading::*;

/// Windows signals new records. We also look unasked, in case it does not.
const LOOK_MS: u32 = 1_000;
/// How often we try again to follow a log that we lost or that was not there.
const RETRY: Duration = Duration::from_secs(30);

/// Closes an event log handle when dropped.
struct Handle(EVT_HANDLE);

impl Handle {
    fn new(raw: EVT_HANDLE) -> io::Result<Handle> {
        if raw == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Handle(raw))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe { EvtClose(self.0) };
    }
}

/// Set by Windows when there is something to read.
struct Signal(HANDLE);

// SAFETY: event objects may be used from any thread.
unsafe impl Send for Signal {}

impl Signal {
    fn new() -> io::Result<Signal> {
        // SAFETY: plain call; the result is checked.
        let h = unsafe { CreateEventW(null(), 1, 1, null()) };
        if h.is_null() { Err(io::Error::last_os_error()) } else { Ok(Signal(h)) }
    }

    /// Waits a moment, then clears the signal. Whatever arrives afterwards
    /// sets it again, so nothing is overlooked as long as we read now.
    fn wait(&self) {
        // SAFETY: we own the handle.
        unsafe {
            WaitForSingleObject(self.0, LOOK_MS);
            ResetEvent(self.0);
        }
    }
}

impl Drop for Signal {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe { CloseHandle(self.0) };
    }
}

fn subscribe(channel: &str, signal: &Signal) -> io::Result<Handle> {
    // SAFETY: the texts are null-terminated and the signal outlives the
    // subscription, which the follower drops first.
    Handle::new(unsafe {
        EvtSubscribe(
            0,
            signal.0,
            wide(channel).as_ptr(),
            null(),
            0,
            null(),
            None,
            EvtSubscribeToFutureEvents,
        )
    })
}

/// The next few records, or none if we have seen them all.
fn next(source: &Handle, wait_ms: u32) -> io::Result<Vec<Handle>> {
    let mut raw = [0; 64];
    let mut n = 0;
    // SAFETY: the array and its length match.
    let ok = unsafe { EvtNext(source.0, raw.len() as u32, raw.as_mut_ptr(), wait_ms, 0, &mut n) };
    if ok != 0 {
        return Ok(raw[..n as usize].iter().map(|h| Handle(*h)).collect());
    }
    // SAFETY: plain call.
    match unsafe { GetLastError() } {
        // A followed log with nothing new answers "invalid operation".
        ERROR_NO_MORE_ITEMS | ERROR_TIMEOUT | ERROR_INVALID_OPERATION => Ok(Vec::new()),
        code => Err(io::Error::from_raw_os_error(code as i32)),
    }
}

/// A record as XML text. `buffer` is reused between calls.
fn render(record: &Handle, buffer: &mut Vec<u16>) -> io::Result<String> {
    loop {
        let (mut used, mut count) = (0, 0);
        let size = (buffer.len() * 2) as u32;
        // SAFETY: the buffer and its length match.
        let ok = unsafe {
            EvtRender(0, record.0, EvtRenderEventXml, size, buffer.as_mut_ptr().cast(), &mut used, &mut count)
        };
        if ok != 0 {
            let text = &buffer[..(used as usize / 2).min(buffer.len())];
            return Ok(String::from_utf16_lossy(text.strip_suffix(&[0]).unwrap_or(text)));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || used <= size {
            return Err(error);
        }
        buffer.resize(used as usize / 2 + 1, 0);
    }
}

/// Reads a saved log through Windows itself, exactly as live records are read.
/// Exists to compare that with our own `.evtx` reader.
pub fn read_file(path: &Path, mut each: impl FnMut(Event)) -> Result<u64> {
    let name = wide(path.to_str().context("the path is not valid text")?);
    let flags = EvtQueryFilePath | EvtQueryForwardDirection;
    // SAFETY: the text is null-terminated.
    let source = Handle::new(unsafe { EvtQuery(0, name.as_ptr(), null(), flags) })
        .with_context(|| format!("opening {}", path.display()))?;
    let mut buffer = Vec::new();
    let mut records = 0;
    loop {
        let batch = next(&source, INFINITE)?;
        if batch.is_empty() {
            return Ok(records);
        }
        for record in batch {
            records += 1;
            winlog::from_xml(&render(&record, &mut buffer)?).into_iter().for_each(&mut each);
        }
    }
}

/// The newest records that a structured query finds, newest first.
pub fn latest(query: &str, most: usize) -> Result<Vec<Event>> {
    let flags = EvtQueryChannelPath | EvtQueryReverseDirection;
    // SAFETY: the text is null-terminated. The query itself names its log.
    let source = Handle::new(unsafe { EvtQuery(0, null(), wide(query).as_ptr(), flags) }).context("asking an event log")?;
    let mut buffer = Vec::new();
    let mut found = Vec::new();
    while found.len() < most {
        let batch = next(&source, INFINITE)?;
        if batch.is_empty() {
            break;
        }
        for record in batch {
            found.extend(winlog::from_xml(&render(&record, &mut buffer)?));
        }
    }
    found.truncate(most);
    Ok(found)
}

/// Whether a log exists and is switched on.
fn enabled(channel: &str) -> io::Result<bool> {
    // SAFETY: the text is null-terminated, and for this property Windows
    // fills in a single value with a boolean in it.
    unsafe {
        let config = Handle::new(EvtOpenChannelConfig(0, wide(channel).as_ptr(), 0))?;
        let mut value: EVT_VARIANT = std::mem::zeroed();
        let mut used = 0;
        let size = size_of::<EVT_VARIANT>() as u32;
        let ok = EvtGetChannelConfigProperty(config.0, EvtChannelConfigEnabled, 0, size, &mut value, &mut used);
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value.Anonymous.BooleanVal != 0)
    }
}

/// Waits until the event log service answers, but no longer than `limit`.
pub fn wait_until_ready(limit: Duration) {
    let give_up = Instant::now() + limit;
    while enabled("System").is_err() {
        if Instant::now() > give_up {
            eprintln!("warning: Windows' event logs do not answer; watching without them");
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Whether an administrator asked PowerShell to record everything of a kind.
fn powershell_records(policy: &str, switch: &str) -> bool {
    let key = format!(r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\{policy}");
    super::windows::dword(HKEY_LOCAL_MACHINE, &key, switch) == Some(1)
}

/// One log we want to follow. `source` is empty while Windows does not let us,
/// or while the log is off or belongs to something that is not installed yet.
struct Subscription {
    channel: &'static str,
    service: &'static str,
    source: Option<Handle>,
}

/// Every log we know, not followed yet.
fn all() -> Vec<Subscription> {
    winlog::channels().map(|(channel, service)| Subscription { channel, service, source: None }).collect()
}

/// What the follower and the others tell each other, in Sigma's names of logs.
#[derive(Default)]
struct Shared {
    /// Logs that rules ask for. The list only grows.
    wanted: Mutex<Vec<&'static str>>,
    /// Logs that can deliver records.
    followed: Mutex<Vec<&'static str>>,
    /// How often the latter changed.
    changes: AtomicUsize,
}

impl Shared {
    fn now_followed(&self, subscriptions: &[Subscription]) {
        let now: Vec<_> = subscriptions.iter().filter(|s| s.source.is_some()).map(|s| s.service).collect();
        let mut followed = self.followed.lock().unwrap();
        if *followed != now {
            *followed = now;
            self.changes.fetch_add(1, Relaxed);
        }
    }
}

pub struct Logs {
    /// Records with the time they reached us.
    pub records: Receiver<(Instant, Event)>,
    shared: Arc<Shared>,
    /// Logs that rules ask for but that were switched off when we started.
    pub switched_off: Vec<(&'static str, &'static str)>,
    /// Whether PowerShell records every script, not just suspicious ones.
    pub all_scripts: bool,
    all_commands: bool,
    stop: Arc<AtomicBool>,
    follower: JoinHandle<()>,
}

impl Logs {
    /// Follows every log that some rule asks for. `skip` names the kinds of
    /// events that are not wanted from logs.
    pub fn start(needs: impl Fn(&str) -> bool, skip: fn(&str) -> bool) -> Result<Logs> {
        let signal = Signal::new().context("preparing to follow event logs")?;
        let (mut switched_off, mut subscriptions) = (Vec::new(), all());
        let mut wanted = Vec::new();
        for s in subscriptions.iter_mut().filter(|s| needs(s.service)) {
            wanted.push(s.service);
            match enabled(s.channel) {
                Ok(true) => match subscribe(s.channel, &signal) {
                    Ok(source) => s.source = Some(source),
                    Err(e) => eprintln!("warning: cannot follow the log {}: {e}", s.channel),
                },
                Ok(false) => switched_off.push((s.channel, s.service)),
                // Belongs to a Windows feature or program this PC lacks.
                Err(_) => {}
            }
        }
        Ok(Logs::follow(subscriptions, wanted, switched_off, signal, skip, RETRY))
    }

    fn follow(
        subscriptions: Vec<Subscription>,
        wanted: Vec<&'static str>,
        switched_off: Vec<(&'static str, &'static str)>,
        signal: Signal,
        skip: fn(&str) -> bool,
        retry: Duration,
    ) -> Logs {
        let shared = Arc::new(Shared { wanted: Mutex::new(wanted), ..Shared::default() });
        shared.now_followed(&subscriptions);
        let (sender, records) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        let (stopping, known) = (Arc::clone(&stop), Arc::clone(&shared));
        let follower = std::thread::spawn(move || follow(&stopping, subscriptions, &known, &signal, skip, retry, &sender));
        Logs {
            records,
            shared,
            switched_off,
            all_scripts: powershell_records("ScriptBlockLogging", "EnableScriptBlockLogging"),
            all_commands: powershell_records("ModuleLogging", "EnableModuleLogging"),
            stop,
            follower,
        }
    }

    /// Counts how often other logs than before could deliver records, as when
    /// Sysmon is switched on or off while we watch.
    pub fn changes(&self) -> usize {
        self.shared.changes.load(Relaxed)
    }

    pub fn supplies(&self, category: &str) -> bool {
        // Unlike scripts, PowerShell never records these on its own.
        if category == "ps_module" && !self.all_commands {
            return false;
        }
        self.shared.followed.lock().unwrap().iter().any(|service| winlog::feeds(service, category))
    }

    /// Has these logs followed as well, within about a second if they are on.
    pub fn want(&self, needs: impl Fn(&str) -> bool) {
        let mut wanted = self.shared.wanted.lock().unwrap();
        for (_, service) in winlog::channels() {
            if needs(service) && !wanted.contains(&service) {
                wanted.push(service);
            }
        }
    }

    pub fn stop(self) {
        self.stop.store(true, Relaxed);
        self.follower.join().ok();
    }
}

fn follow(
    stop: &AtomicBool,
    mut subscriptions: Vec<Subscription>,
    shared: &Shared,
    signal: &Signal,
    skip: fn(&str) -> bool,
    retry: Duration,
    sender: &Sender<(Instant, Event)>,
) {
    let mut buffer = Vec::new();
    let mut retried = Instant::now();
    let mut asked = shared.wanted.lock().unwrap().len();
    while !stop.load(Relaxed) {
        signal.wait();
        let mut lost = Vec::new();
        for s in &mut subscriptions {
            while let Some(source) = &s.source {
                match next(source, 0) {
                    Ok(batch) if batch.is_empty() => break,
                    Ok(batch) => {
                        for record in batch {
                            // A record cannot be shown if its log was cleared
                            // meanwhile. The clearing is itself recorded.
                            let Ok(text) = render(&record, &mut buffer) else { continue };
                            for event in winlog::from_xml(&text) {
                                if !skip(&event.category) {
                                    sender.send((Instant::now(), event)).ok();
                                }
                            }
                        }
                    }
                    Err(e) => {
                        lost.push(format!("{} ({e})", s.channel));
                        s.source = None;
                    }
                }
            }
        }
        if !lost.is_empty() {
            // Stopping the log service is also what attackers do.
            eprintln!("warning: lost these logs, trying again: {}", lost.join(", "));
        }
        let wanted = shared.wanted.lock().unwrap().clone();
        if retried.elapsed() > retry || wanted.len() != asked {
            retried = Instant::now();
            asked = wanted.len();
            let (mut back, mut gone) = (Vec::new(), Vec::new());
            for s in subscriptions.iter_mut().filter(|s| wanted.contains(&s.service)) {
                match (enabled(s.channel), &s.source) {
                    (Ok(true), None) => {
                        if let Ok(source) = subscribe(s.channel, signal) {
                            back.push(s.channel);
                            s.source = Some(source);
                        }
                    }
                    // Windows need not say so to those who follow a log.
                    (Ok(false), Some(_)) => {
                        gone.push(s.channel);
                        s.source = None;
                    }
                    (Err(e), Some(_)) if e.raw_os_error() == Some(ERROR_EVT_CHANNEL_NOT_FOUND as i32) => {
                        gone.push(s.channel);
                        s.source = None;
                    }
                    _ => {}
                }
            }
            shared.now_followed(&subscriptions);
            if !back.is_empty() {
                eprintln!("These logs can be read now: {}", back.join(", "));
            }
            if !gone.is_empty() {
                eprintln!("warning: these logs were switched off or removed: {}", gone.join(", "));
            }
        }
    }
}

/// Writes a harmless record to the Application log.
pub fn write_test_record(source: &str) -> io::Result<()> {
    // SAFETY: valid text in, results checked, and the handle is closed.
    unsafe {
        let log = RegisterEventSourceW(null(), wide(source).as_ptr());
        if log.is_null() {
            return Err(io::Error::last_os_error());
        }
        let text = wide("Test record");
        let texts = [text.as_ptr()];
        let ok = ReportEventW(log, EVENTLOG_INFORMATION_TYPE, 0, 1, null_mut(), 1, 0, texts.as_ptr(), null());
        let error = io::Error::last_os_error();
        DeregisterEventSource(log);
        if ok == 0 { Err(error) } else { Ok(()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everyone may read and write the Application log, so this needs no
    /// administrator rights.
    #[test]
    fn follows_a_log_through_quiet_spells() {
        const SOURCE: &str = "edr-unit-test";
        let logs = Logs::start(|service| service == "application", |_| false).unwrap();
        assert!(logs.supplies("service:application") && !logs.supplies("service:system"));
        for _ in 0..2 {
            // Longer than one look, so that the log has nothing new to give.
            std::thread::sleep(Duration::from_millis(u64::from(LOOK_MS) + 500));
            write_test_record(SOURCE).unwrap();
            let give_up = Instant::now() + Duration::from_secs(10);
            loop {
                let left = give_up.saturating_duration_since(Instant::now());
                let (_, event) = logs.records.recv_timeout(left).expect("the record never came");
                if event.text("Provider_Name").is_some_and(|p| p == SOURCE) {
                    assert_eq!(event.category, "service:application");
                    assert_eq!(event.text("Data").unwrap(), "Test record");
                    break;
                }
            }
        }
        // New rules can ask for more.
        let before = logs.changes();
        logs.want(|service| service == "system" || service == "no such log");
        let give_up = Instant::now() + Duration::from_secs(10);
        while logs.changes() == before && Instant::now() < give_up {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(logs.supplies("service:application") && logs.supplies("service:system"));
        logs.stop();
    }

    #[test]
    fn follows_a_log_that_comes_later() {
        let wait = |logs: &Logs| {
            let give_up = Instant::now() + Duration::from_secs(10);
            while logs.changes() == 0 && Instant::now() < give_up {
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        let late = |channel, service| {
            let one = vec![Subscription { channel, service, source: None }];
            Logs::follow(one, vec![service], Vec::new(), Signal::new().unwrap(), |_| false, Duration::from_millis(100))
        };
        let logs = late("Application", "application");
        assert!(!logs.supplies("service:application"));
        wait(&logs);
        assert!(logs.supplies("service:application"));
        logs.stop();

        let logs = late("PIDboss-No-Such-Log/Operational", "sysmon");
        std::thread::sleep(Duration::from_millis(u64::from(LOOK_MS) * 2));
        assert_eq!(logs.changes(), 0);
        logs.stop();
    }
}
