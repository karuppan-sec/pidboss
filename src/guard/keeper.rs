//! Looks after one of our two services: starts it again, wakes it up, or makes
//! it anew.

use super::health::Process;
use super::settings;
use super::{witness, Harm, Signal, WELL};
use crate::service::{self, Handle, Part};
use anyhow::{Context, Result};
use std::fs;
use std::io;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Services::*;

/// How often a service is asked whether it is well, and for how long it may
/// say no, or nothing, before it is started afresh.
const PING: Duration = Duration::from_secs(10);
const PATIENCE: Duration = Duration::from_secs(90);
/// How long a service may take to start or stop.
const LIMBO: Duration = Duration::from_secs(90);
/// How often to try to make a service that Windows does not let us make.
const AGAIN: Duration = Duration::from_secs(10);
/// A service that someone keeps deleting is made anew at most this often. In
/// between, it runs until it ends.
const ANEW: Duration = Duration::from_secs(60);

/// A question that may take Windows half a minute to give up on.
struct Ping {
    asked: Instant,
    answer: Option<Receiver<io::Result<()>>>,
    well: Instant,
}

impl Ping {
    fn new() -> Ping {
        Ping { asked: Instant::now(), answer: None, well: Instant::now() }
    }

    /// For how long the service has not been well.
    fn look(&mut self, part: Part) -> Duration {
        match self.answer.as_ref().map(Receiver::try_recv) {
            Some(Ok(answer)) => {
                self.answer = None;
                if answer.is_ok() {
                    self.well = Instant::now();
                }
            }
            Some(Err(TryRecvError::Disconnected)) => self.answer = None,
            _ => {}
        }
        if self.answer.is_none() && self.asked.elapsed() > PING {
            self.asked = Instant::now();
            let (sender, answer) = channel();
            self.answer = Some(answer);
            std::thread::spawn(move || sender.send(service::control(part, WELL)));
        }
        self.well.elapsed()
    }
}

pub struct Keeper {
    part: Part,
    process: Option<Process>,
    /// How many looks in a row found it asleep.
    naps: u32,
    ping: Ping,
    /// Since when it has been starting or stopping.
    limbo: Option<Instant>,
    /// It runs without Windows' knowledge while Windows refuses the service.
    bare: Option<Child>,
    tried: Option<Instant>,
    renewed: Option<Instant>,
}

impl Keeper {
    pub fn new(part: Part) -> Keeper {
        Keeper { part, process: None, naps: 0, ping: Ping::new(), limbo: None, bare: None, tried: None, renewed: None }
    }

    /// The process, to be told at once when it ends.
    pub fn process(&self) -> Option<&Process> {
        self.process.as_ref()
    }

    /// Something looks wrong, and a second look should come soon.
    pub fn suspicious(&self) -> bool {
        self.naps > 0
    }

    /// `locked` tells whether anything but a sleeping process is ours to
    /// change; it may be asked late, because the answer can take a while.
    pub fn look(&mut self, locked: &mut dyn FnMut() -> bool, harms: &mut Vec<Harm>) -> Result<()> {
        let manager = Handle::manager(SC_MANAGER_CONNECT)?;
        let service = match Handle::named(&manager, self.part.name(), SERVICE_QUERY_STATUS) {
            Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
                if locked() {
                    self.mend(harms)?;
                }
                return Ok(());
            }
            service => service?,
        };
        let Some(service) = service else {
            if locked() {
                if self.bare_runs() {
                    if self.tried.is_none_or(|t| t.elapsed() > AGAIN) {
                        self.anew(&manager)?;
                    }
                } else {
                    harms.push(Harm::Removed(self.part));
                    self.anew(&manager)?;
                }
            }
            return Ok(());
        };
        let status = service.process_status()?;
        if status.dwCurrentState == SERVICE_STOPPED {
            self.naps = 0;
            self.limbo = None;
            if self.bare_runs() || !locked() {
                return Ok(());
            }
            let harm = self.how_it_ended(&status);
            if harm.is_none() {
                settings::close(self.part)?;
            }
            harms.extend(harm);
            drop(service);
            return self.revive(harms);
        }
        if status.dwProcessId == 0 {
            return Ok(());
        }
        if self.process.as_ref().is_none_or(|p| p.pid != status.dwProcessId) {
            self.process = Some(Process::open(status.dwProcessId).context("opening the process")?);
            witness::note(self.part, status.dwProcessId);
            self.ping = Ping::new();
            self.naps = 0;
        }
        let Some(process) = &self.process else { return Ok(()) };
        if process.ended().is_some() {
            // Windows is about to notice.
            return Ok(());
        }
        self.naps = if process.asleep() { self.naps + 1 } else { 0 };
        if self.naps >= 2 {
            self.naps = 0;
            harms.push(Harm::Frozen(self.part));
            if process.wake() {
                return Ok(());
            }
            return self.restart(harms);
        }
        if status.dwCurrentState == SERVICE_RUNNING {
            self.limbo = None;
            if self.naps == 0 && self.ping.look(self.part) > PATIENCE {
                harms.push(Harm::Stuck(self.part));
                return self.restart(harms);
            }
        } else if self.limbo.get_or_insert_with(Instant::now).elapsed() > LIMBO {
            harms.push(Harm::Stuck(self.part));
            return self.restart(harms);
        }
        Ok(())
    }

    /// For how long it has not been well, by its own account.
    pub fn unwell(&self) -> Duration {
        self.ping.well.elapsed()
    }

    fn how_it_ended(&mut self, status: &SERVICE_STATUS_PROCESS) -> Option<Harm> {
        let code = self.process.take().and_then(|p| p.ended());
        match status.dwWin32ExitCode {
            // The PC has just started, or it was allowed to stop.
            ERROR_SERVICE_NEVER_STARTED | NO_ERROR => None,
            ERROR_SERVICE_SPECIFIC_ERROR => Some(Harm::GaveUp(self.part)),
            _ => Some(Harm::Ended(self.part, code)),
        }
    }

    fn bare_runs(&mut self) -> bool {
        self.bare.as_mut().is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }

    fn mend(&self, harms: &mut Vec<Harm>) -> io::Result<()> {
        if replace_file(self.part)? {
            harms.push(Harm::File(self.part));
        }
        for part in settings::unbar()? {
            harms.push(Harm::Barred(part));
        }
        let changed = settings::mend(self.part)?;
        if !changed.is_empty() {
            harms.push(Harm::Changed(self.part, changed));
        }
        Ok(())
    }

    /// Ends what is left of it and starts it again.
    fn restart(&mut self, harms: &mut Vec<Harm>) -> Result<()> {
        if let Some(process) = self.process.take() {
            process.end(Duration::from_secs(5)).context("ending it")?;
        }
        self.limbo = None;
        self.revive(harms)
    }

    pub fn revive(&mut self, harms: &mut Vec<Harm>) -> Result<()> {
        if let Err(e) = self.mend(harms) {
            eprintln!("warning: {} could not be put right: {e}", self.part.name());
        }
        self.ping = Ping::new();
        let manager = Handle::manager(SC_MANAGER_CONNECT)?;
        // Windows takes a moment to notice that a process has ended.
        let give_up = Instant::now() + Duration::from_secs(3);
        loop {
            let Some(service) = Handle::named(&manager, self.part.name(), SERVICE_START | SERVICE_QUERY_STATUS)? else {
                return self.anew(&manager);
            };
            match service.begin().map_err(|e| (e.raw_os_error().map(|c| c as u32), e)) {
                Ok(()) | Err((Some(ERROR_SHUTDOWN_IN_PROGRESS), _)) => return Ok(()),
                Err((Some(ERROR_SERVICE_ALREADY_RUNNING), _)) => {
                    let new = service.process_status()?.dwProcessId;
                    let gone = new == 0 || Process::open(new).map_or(true, |p| p.ended().is_some());
                    if !gone || Instant::now() > give_up {
                        return Ok(());
                    }
                }
                Err((Some(ERROR_SERVICE_MARKED_FOR_DELETE), _)) => {
                    harms.push(Harm::Removed(self.part));
                    drop(service);
                    return self.anew(&manager);
                }
                Err((_, e)) if Instant::now() > give_up => return Err(e).context("starting it"),
                Err(_) => {}
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Someone had the service deleted. That happens once it stops, so it is
    /// ended and made anew before anyone else ends it.
    pub fn renew(&mut self) -> Result<()> {
        if self.renewed.is_some_and(|t| t.elapsed() < ANEW) {
            return Ok(());
        }
        self.renewed = Some(Instant::now());
        if let Some(process) = self.process.take() {
            process.end(Duration::from_secs(5)).context("ending it")?;
        }
        self.anew(&Handle::manager(SC_MANAGER_CONNECT)?)
    }

    fn anew(&mut self, manager: &Handle) -> Result<()> {
        self.tried = Some(Instant::now());
        if let Err(e) = replace_file(self.part) {
            eprintln!("warning: the program could not be put back: {e}");
        }
        // The old one may take a moment to go.
        let give_up = Instant::now() + Duration::from_secs(if self.bare.is_some() { 0 } else { 2 });
        loop {
            match service::create(self.part) {
                Ok(new) => {
                    if let Some(mut child) = self.bare.take() {
                        child.kill().ok();
                        child.wait().ok();
                    }
                    self.ping = Ping::new();
                    return new.begin().context("starting the new service");
                }
                Err(_) if Instant::now() < give_up => std::thread::sleep(Duration::from_millis(100)),
                Err(e) if self.bare_runs() => {
                    drop(e);
                    return Ok(());
                }
                Err(e) => {
                    let _ = manager;
                    // Whoever keeps the old one open can keep Windows from
                    // letting go of it. Then it runs without being a service.
                    eprintln!("warning: Windows does not take {} back ({e}), so it runs without", self.part.name());
                    let mut command = Command::new(self.part.program());
                    command.args([self.part.command(), service::BARE]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
                    self.bare = Some(command.spawn().context("starting it without a service")?);
                    return Ok(());
                }
            }
        }
    }
}

/// Both programs are the same file under two names. If the other one is gone or
/// not like ours, it is replaced. Tells whether that was needed.
pub fn replace_file(part: Part) -> io::Result<bool> {
    let (mine, other) = (std::env::current_exe()?, part.program());
    if mine.parent() != other.parent() || mine == other {
        return Ok(false);
    }
    let content = fs::read(&mine)?;
    if fs::read(&other).is_ok_and(|there| there == content) {
        return Ok(false);
    }
    fs::create_dir_all(service::folder())?;
    fs::remove_file(&other).ok();
    fs::write(&other, content)?;
    Ok(true)
}

/// While one of us holds a file this way, nobody can change, rename or delete
/// it, whatever their rights.
pub fn hold(path: &std::path::Path) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(path)
}

/// Waits for the process to end, for one of the signals, or for `patience`.
/// Tells which signals came.
pub fn wait(process: Option<&Process>, signals: &[&Signal], patience: Duration) -> Vec<bool> {
    use windows_sys::Win32::System::Threading::{WaitForMultipleObjects, WaitForSingleObject};
    let mut handles: Vec<HANDLE> = signals.iter().map(|s| s.0).collect();
    handles.extend(process.map(Process::raw));
    // SAFETY: all handles stay open meanwhile.
    let first = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, patience.as_millis() as u32) };
    let first = first.wrapping_sub(WAIT_OBJECT_0) as usize;
    // SAFETY: as above.
    signals.iter().enumerate().map(|(i, s)| i == first || unsafe { WaitForSingleObject(s.0, 0) } == WAIT_OBJECT_0).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_file_cannot_be_moved_or_changed() {
        let file = std::env::temp_dir().join(format!("edr-held-test-{}", std::process::id()));
        fs::write(&file, "ours").unwrap();
        let held = hold(&file).unwrap();
        assert!(fs::write(&file, "theirs").is_err());
        assert!(fs::rename(&file, file.with_extension("x")).is_err());
        assert!(fs::remove_file(&file).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), "ours", "but read");
        drop(held);
        fs::remove_file(&file).unwrap();
    }

    #[test]
    fn a_signal_or_the_end_of_a_process_ends_the_wait() {
        let (quiet, loud) = (Signal::new().unwrap(), Signal::new().unwrap());
        loud.give();
        assert_eq!(wait(None, &[&quiet, &loud], Duration::from_secs(5)), [false, true]);
        assert_eq!(wait(None, &[&quiet, &loud], Duration::ZERO), [false, false], "each counts once");
        let mut child = Command::new("cmd.exe").args(["/c", "exit 3"]).spawn().unwrap();
        let process = Process::open(child.id()).unwrap();
        let start = Instant::now();
        assert_eq!(wait(Some(&process), &[&quiet], Duration::from_secs(20)), [false]);
        assert!(start.elapsed() < Duration::from_secs(15));
        assert_eq!(process.ended(), Some(3));
        child.wait().unwrap();
    }
}
