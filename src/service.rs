//! Runs the sensor and its guard as Windows services: they start with the PC,
//! and Windows starts them again whenever they end without being asked to.

use crate::guard::{self, permit, task};
use crate::live;
use crate::respond::kernel;
use anyhow::{bail, Context, Result};
use std::fs::{self, File};
use std::io;
use std::os::windows::io::IntoRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering::SeqCst};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::{DELETE, READ_CONTROL, WRITE_DAC};
use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};
use windows_sys::Win32::System::Services::*;

const DRIVER: &str = "PIDbossDriver";
const DRIVER_FILE: &str = "pidboss.sys";
/// Follows the command of a sensor that has no guard.
pub const ALONE: &str = "alone";
/// Follows the command if Windows does not take the service, so that it runs
/// without being one.
pub const BARE: &str = "bare";
/// How long Windows waits before it starts a service again, in milliseconds.
/// The last delay repeats for as long as it keeps failing.
pub const RESTARTS: [u32; 5] = [1_000, 1_000, 5_000, 5_000, 30_000];
/// Seconds without trouble until that starts from the beginning.
pub const FORGET: u32 = 60 * 60;
/// How long the server may take to say that stopping is allowed.
const PERMIT: Duration = Duration::from_secs(12);
/// The last report to the server may take this long.
const STOP_TIME: Duration = Duration::from_secs(40);
const MAX_LOG_BYTES: u64 = 1024 * 1024;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// One of our two services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Part {
    Sensor,
    Guard,
}

impl std::fmt::Display for Part {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Part::Sensor => "sensor",
            Part::Guard => "guard",
        })
    }
}

impl Part {
    pub const BOTH: [Part; 2] = [Part::Sensor, Part::Guard];

    pub fn name(self) -> &'static str {
        match self {
            Part::Sensor => "EdrSensor",
            Part::Guard => "EdrGuard",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Part::Sensor => "PIDboss sensor",
            Part::Guard => "PIDboss guard",
        }
    }

    pub fn about(self) -> &'static str {
        match self {
            Part::Sensor => "Watches this PC for signs of an attack and reports them to the PIDboss server.",
            Part::Guard => "Keeps the PIDboss sensor running. The PIDboss portal can allow stopping both.",
        }
    }

    /// The same program under two names, so that each can bring the other's
    /// back.
    pub fn file(self) -> &'static str {
        match self {
            Part::Sensor => "edr.exe",
            Part::Guard => "edr-guard.exe",
        }
    }

    pub fn program(self) -> PathBuf {
        folder().join(self.file())
    }

    /// What the service runs its program with.
    pub fn command(self) -> &'static str {
        match self {
            Part::Sensor => "service",
            Part::Guard => "guard",
        }
    }

    pub fn command_line(self) -> String {
        format!("\"{}\" {}", self.program().display(), self.command())
    }
}

pub(crate) fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Closes a service handle when dropped.
pub(crate) struct Handle(SC_HANDLE);

impl Handle {
    fn new(raw: SC_HANDLE) -> io::Result<Handle> {
        if raw.is_null() { Err(io::Error::last_os_error()) } else { Ok(Handle(raw)) }
    }

    pub(crate) fn raw(&self) -> SC_HANDLE {
        self.0
    }

    pub(crate) fn manager(access: u32) -> io::Result<Handle> {
        // SAFETY: plain call; the result is checked.
        Handle::new(unsafe { OpenSCManagerW(null(), null(), access) })
    }

    /// The sensor's service, or `None` if it is not installed.
    fn service(manager: &Handle, access: u32) -> io::Result<Option<Handle>> {
        Handle::named(manager, Part::Sensor.name(), access)
    }

    pub(crate) fn named(manager: &Handle, name: &str, access: u32) -> io::Result<Option<Handle>> {
        // SAFETY: the name is null-terminated.
        match Handle::new(unsafe { OpenServiceW(manager.0, wide(name).as_ptr(), access) }) {
            Ok(service) => Ok(Some(service)),
            Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn state(&self) -> io::Result<u32> {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: plain data out.
        check(unsafe { QueryServiceStatus(self.0, &mut status) })?;
        Ok(status.dwCurrentState)
    }

    pub(crate) fn process_status(&self) -> io::Result<SERVICE_STATUS_PROCESS> {
        let (mut status, mut n) = (SERVICE_STATUS_PROCESS::default(), 0);
        // SAFETY: the buffer is as large as we say.
        check(unsafe {
            let size = size_of::<SERVICE_STATUS_PROCESS>() as u32;
            QueryServiceStatusEx(self.0, SC_STATUS_PROCESS_INFO, (&raw mut status).cast(), size, &mut n)
        })?;
        Ok(status)
    }

    /// Has Windows start it, and does not wait.
    pub(crate) fn begin(&self) -> io::Result<()> {
        // SAFETY: no arguments are passed.
        check(unsafe { StartServiceW(self.0, 0, null()) })
    }

    fn wait_for(&self, state: u32, limit: Duration) -> Result<()> {
        let give_up = Instant::now() + limit;
        while self.state()? != state {
            if Instant::now() > give_up {
                bail!("the service did not respond within {} seconds", limit.as_secs());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        let mut status = SERVICE_STATUS::default();
        // SAFETY: plain data out.
        if let Err(e) = check(unsafe { ControlService(self.0, SERVICE_CONTROL_STOP, &mut status) }) {
            if e.raw_os_error() != Some(ERROR_SERVICE_NOT_ACTIVE as i32) {
                return Err(e).context("stopping the service");
            }
        }
        self.wait_for(SERVICE_STOPPED, STOP_TIME)
    }

    /// Starts the sensor and sees whether it keeps running.
    fn start(&self) -> Result<()> {
        match self.begin() {
            // Its guard, or Windows, was faster.
            Err(e) if e.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) => return Err(e).context("starting the service"),
            _ => {}
        }
        self.wait_for(SERVICE_RUNNING, Duration::from_secs(30))?;
        // It reports as running before it has loaded its rules.
        std::thread::sleep(Duration::from_secs(5));
        if self.state()? != SERVICE_RUNNING {
            bail!("the service stopped again; see {}", log_path(Part::Sensor).display());
        }
        Ok(())
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// Whether the service is installed and not stopped.
pub fn running() -> bool {
    let state = || -> io::Result<Option<u32>> {
        let manager = Handle::manager(SC_MANAGER_CONNECT)?;
        Handle::service(&manager, SERVICE_QUERY_STATUS)?.map(|s| s.state()).transpose()
    };
    matches!(state(), Ok(Some(state)) if state != SERVICE_STOPPED)
}

/// Whether a service of this name runs, whoever it belongs to.
pub fn runs(name: &str) -> bool {
    let state = || -> io::Result<Option<u32>> {
        let manager = Handle::manager(SC_MANAGER_CONNECT)?;
        Handle::named(&manager, name, SERVICE_QUERY_STATUS)?.map(|s| s.state()).transpose()
    };
    matches!(state(), Ok(Some(SERVICE_RUNNING)))
}

/// Only administrators can change files here. A service has full rights, so
/// its program must not sit where any other program could replace it.
pub fn folder() -> PathBuf {
    let base = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    PathBuf::from(base).join("edr")
}

/// Copies this program and the rules to [`folder`] and starts the service, with
/// a guard or without. Replaces an earlier version. If only the mode cannot be
/// had, the sensor is installed and runs all the same, and the reason is the
/// inner result.
pub fn install(rules: &Path, mode: &Mode, guarded: bool) -> Result<Result<()>> {
    let manager = Handle::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)
        .context("installing needs a terminal that runs as administrator")?;
    let this = std::env::current_exe()?;
    if this.parent().and_then(|p| p.canonicalize().ok()) == folder().canonicalize().ok() {
        bail!("run the new edr.exe, not the installed one");
    }
    halt(&manager)?;
    let folder = folder();
    fs::create_dir_all(&folder).with_context(|| format!("creating {}", folder.display()))?;
    let parts = if guarded { &Part::BOTH[..] } else { &[Part::Sensor] };
    for part in parts {
        let program = part.program();
        once_free(|| fs::copy(&this, &program)).with_context(|| format!("writing {}", program.display()))?;
    }
    replace_rules(rules, &folder.join("rules"))?;
    if !guarded {
        delete(&manager, Part::Guard)?;
        fs::remove_file(Part::Guard.program()).ok();
    }
    for part in parts {
        create(*part).with_context(|| format!("setting up the service {}", part.name()))?;
    }
    if guarded {
        // Only Windows' own account can make one that administrators cannot
        // change. The guard does that as it starts.
        task::create(false, &[])?;
    } else {
        protect(Part::Sensor, false)?;
        let sensor = Handle::service(&manager, SERVICE_CHANGE_CONFIG)?.context("the service is gone again")?;
        // Windows' record tells the sensor that nobody looks after it.
        let command = wide(&format!("{} {ALONE}", Part::Sensor.command_line()));
        // SAFETY: the text is null-terminated; nothing else changes.
        check(unsafe {
            ChangeServiceConfigW(
                sensor.0, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, command.as_ptr(), null(), null_mut(),
                null(), null(), null(), null(),
            )
        })?;
    }
    if let Mode::Kernel(Some(_)) = mode {
        kernel::trust_again()?;
    }
    let mode = set_mode(mode);
    // Not more than that: the service is protected from administrators by now.
    let sensor = Handle::service(&manager, SERVICE_START | SERVICE_QUERY_STATUS)?.context("the service is gone again")?;
    sensor.start()?;
    if guarded {
        let guard = Handle::named(&manager, Part::Guard.name(), SERVICE_START | SERVICE_QUERY_STATUS)?;
        guard.context("the guard is gone again")?.start()?;
    }
    Ok(mode)
}

/// Stops both services, if the server allows it, and the check.
fn halt(manager: &Handle) -> Result<()> {
    let look = |part: Part| -> io::Result<Option<(Handle, SERVICE_STATUS_PROCESS)>> {
        let Some(service) = Handle::named(manager, part.name(), SERVICE_QUERY_STATUS)? else { return Ok(None) };
        let status = service.process_status()?;
        Ok(Some((service, status)))
    };
    let give_up = Instant::now() + PERMIT;
    for part in [Part::Guard, Part::Sensor] {
        while let Some((_, status)) = look(part)? {
            if status.dwCurrentState == SERVICE_STOPPED || status.dwControlsAccepted & SERVICE_ACCEPT_STOP != 0 {
                break;
            }
            // Perhaps it has not heard yet that it may.
            for part in Part::BOTH {
                control(part, guard::NEWS).ok();
            }
            if Instant::now() > give_up {
                bail!(
                    "PIDboss does not let itself be stopped here. In the portal, open Machines, choose \"Allow stopping\" \
                     for this PC, and run this again. If the server is gone for good, start Windows in safe mode and run it there"
                );
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    // In safe mode, nobody has opened these yet.
    for part in Part::BOTH {
        protect(part, false).with_context(|| format!("this needs a terminal that runs as administrator ({})", part.name()))?;
    }
    if let Err(e) = task::remove() {
        eprintln!("warning: {e:#}");
    }
    for part in [Part::Guard, Part::Sensor] {
        if let Some(service) = Handle::named(manager, part.name(), SERVICE_STOP | SERVICE_QUERY_STATUS)? {
            service.stop()?;
        }
    }
    Ok(())
}

/// Lets administrators stop, change and delete a service, or not.
pub fn protect(part: Part, locked: bool) -> io::Result<()> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    match Handle::named(&manager, part.name(), READ_CONTROL | WRITE_DAC)? {
        Some(service) => guard::protect(&service, locked),
        None => Ok(()),
    }
}

/// Sends one of our own messages to a service.
pub fn control(part: Part, message: u32) -> io::Result<()> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    let service = Handle::named(&manager, part.name(), SERVICE_USER_DEFINED_CONTROL)?;
    let service = service.ok_or_else(|| io::Error::from_raw_os_error(ERROR_SERVICE_DOES_NOT_EXIST as i32))?;
    let mut status = SERVICE_STATUS::default();
    // SAFETY: plain data out.
    check(unsafe { ControlService(service.0, message, &mut status) })
}

/// Makes a service, or sets it up afresh if it is there. Does not start it.
pub(crate) fn create(part: Part) -> io::Result<Handle> {
    let manager = Handle::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let service = match Handle::named(&manager, part.name(), SERVICE_ALL_ACCESS)? {
        Some(service) => service,
        None => {
            let (name, title, command) = (wide(part.name()), wide(part.title()), wide(&part.command_line()));
            // SAFETY: all texts are null-terminated and outlive the call.
            // Without an account name, Windows uses its own system account.
            Handle::new(unsafe {
                CreateServiceW(
                    manager.0, name.as_ptr(), title.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.as_ptr(), null(), null_mut(), null(), null(), null(),
                )
            })?
        }
    };
    configure(&service, part)?;
    guard::protect(&service, true)?;
    Ok(service)
}

fn delete(manager: &Handle, part: Part) -> Result<()> {
    if let Some(service) = Handle::named(manager, part.name(), DELETE)? {
        // SAFETY: we own the handle.
        check(unsafe { DeleteService(service.0) }).with_context(|| format!("removing the service {}", part.name()))?;
    }
    Ok(())
}

/// Tells Windows everything about a service. The guard compares Windows'
/// record with the same; see `guard::settings`.
pub(crate) fn configure(service: &Handle, part: Part) -> io::Result<()> {
    let (command, title, account) = (wide(&part.command_line()), wide(part.title()), wide("LocalSystem"));
    let mut about = wide(part.about());
    let about = SERVICE_DESCRIPTIONW { lpDescription: about.as_mut_ptr() };
    let mut restarts = RESTARTS.map(|ms| SC_ACTION { Type: SC_ACTION_RESTART, Delay: ms });
    let actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: FORGET,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: restarts.len() as u32,
        lpsaActions: restarts.as_mut_ptr(),
    };
    // Also restart after an orderly end that nobody asked for.
    let always = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    // Two empty texts: it depends on nothing, whatever someone wrote there.
    let nothing = [0u16; 2];
    // SAFETY: all texts are null-terminated, each structure matches its level,
    // and all outlive the calls.
    unsafe {
        check(ChangeServiceConfigW(
            service.0, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.as_ptr(), null(),
            null_mut(), nothing.as_ptr(), account.as_ptr(), nothing.as_ptr(), title.as_ptr(),
        ))?;
        check(ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, (&raw const about).cast()))?;
        check(ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const actions).cast()))?;
        check(ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&raw const always).cast()))
    }
}

/// Starts Windows' Task Scheduler if it does not run. Tells whether that was
/// needed.
pub fn start_scheduler() -> io::Result<bool> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    let Some(service) = Handle::named(&manager, "Schedule", SERVICE_QUERY_STATUS | SERVICE_START)? else { return Ok(false) };
    if service.state()? != SERVICE_STOPPED {
        return Ok(false);
    }
    service.begin().map(|()| true)
}

/// Repeats a change to the program's file for a while: a service reports as
/// stopped shortly before its process ends and lets go of the file.
fn once_free<T>(change: impl Fn() -> io::Result<T>) -> io::Result<T> {
    let give_up = Instant::now() + Duration::from_secs(15);
    loop {
        match change() {
            Err(_) if Instant::now() < give_up => std::thread::sleep(Duration::from_millis(200)),
            result => return result,
        }
    }
}

/// Copies rule files, so that rules dropped since the last version go away.
fn replace_rules(from: &Path, to: &Path) -> Result<()> {
    if to.exists() {
        fs::remove_dir_all(to).with_context(|| format!("replacing {}", to.display()))?;
    }
    copy_rules(from, to)
}

fn copy_rules(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from).with_context(|| format!("opening {}", from.display()))? {
        let entry = entry?;
        let (path, target) = (entry.path(), to.join(entry.file_name()));
        if entry.file_type()?.is_dir() {
            copy_rules(&path, &target)?;
        } else {
            // Licenses and credits travel with the rules.
            fs::copy(&path, &target).with_context(|| format!("writing {}", target.display()))?;
        }
    }
    Ok(())
}

/// How deep the sensor sits in Windows.
#[derive(Debug, Clone, PartialEq)]
pub enum Mode {
    /// Works on every PC.
    User,
    /// With the driver, which blocks programs and guards the sensor. The file
    /// is the driver to use, or `None` for the one that is installed.
    Kernel(Option<PathBuf>),
}

/// Changes the mode. The sensor must not run meanwhile. If it fails, the
/// earlier mode stays.
fn set_mode(mode: &Mode) -> Result<()> {
    match mode {
        Mode::User if has_driver() => remove_driver(),
        Mode::User | Mode::Kernel(None) => Ok(()),
        Mode::Kernel(Some(file)) => {
            let new = fs::read(file).with_context(|| format!("reading {}", file.display()))?;
            let place = folder().join(DRIVER_FILE);
            let old = if has_driver() { Some(fs::read(&place).context("reading the earlier driver")?) } else { None };
            if old.is_some() {
                remove_driver()?;
            }
            // Only starting it shows whether Windows accepts it.
            let Err(e) = add_driver(&new).and_then(|()| kernel::start_driver().map(|_| ())) else { return Ok(()) };
            if has_driver() {
                remove_driver()?;
            }
            if let Some(old) = old {
                add_driver(&old).context("bringing the earlier driver back")?;
            }
            Err(e)
        }
    }
}

/// Changes the mode of an installed sensor. It runs again afterwards, whether
/// that worked or not.
pub fn change_mode(mode: &Mode) -> Result<()> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    Handle::service(&manager, SERVICE_QUERY_STATUS)?.context("install the sensor first, with \"edr install\"")?;
    halt(&manager)?;
    if let Mode::Kernel(_) = mode {
        kernel::trust_again()?;
    }
    let changed = set_mode(mode);
    let service = Handle::service(&manager, SERVICE_START | SERVICE_QUERY_STATUS)?.context("the service is gone")?;
    service.start()?;
    if let Some(guard) = Handle::named(&manager, Part::Guard.name(), SERVICE_START | SERVICE_QUERY_STATUS)? {
        guard.start()?;
    }
    changed
}

/// Registers the driver next to the sensor, which starts it.
fn add_driver(content: &[u8]) -> Result<()> {
    let manager = Handle::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let place = folder().join(DRIVER_FILE);
    fs::write(&place, content).with_context(|| format!("writing {}", place.display()))?;
    let (name, title, path) = (wide(DRIVER), wide("PIDboss driver"), wide(&place.to_string_lossy()));
    // SAFETY: all texts are null-terminated and outlive the call. Started by
    // the sensor and not with Windows, so that a driver that makes trouble can
    // be left off; see `kernel::start_driver`.
    let made = Handle::new(unsafe {
        CreateServiceW(
            manager.0, name.as_ptr(), title.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, path.as_ptr(), null(), null_mut(), null(), null(), null(),
        )
    });
    if let Err(e) = made {
        fs::remove_file(&place).ok();
        return Err(e).context("registering the driver");
    }
    Ok(())
}

/// Whether the driver runs, or `None` if this PC has none.
pub fn driver_runs() -> Result<Option<bool>> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    let driver = Handle::named(&manager, DRIVER, SERVICE_QUERY_STATUS)?;
    Ok(driver.map(|d| d.state()).transpose()?.map(|state| state == SERVICE_RUNNING))
}

/// Starts the installed driver. Use `kernel::start_driver`, which takes care
/// that a bad one is not started again and again.
pub fn start_driver() -> Result<()> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    let driver = Handle::named(&manager, DRIVER, SERVICE_QUERY_STATUS | SERVICE_START)?.context("there is no driver")?;
    // SAFETY: no arguments are passed.
    check(unsafe { StartServiceW(driver.0, 0, null()) }).map_err(|e| match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_INVALID_IMAGE_HASH) => anyhow::anyhow!(
            "Windows refuses the driver, because Microsoft has not signed it. That is fine: use user mode, and leave Windows' driver signature checks on"
        ),
        Some(ERROR_PROC_NOT_FOUND) => anyhow::anyhow!("the driver needs Windows 10 version 2004 or later"),
        _ => anyhow::Error::from(e).context("starting the driver"),
    })?;
    driver.wait_for(SERVICE_RUNNING, Duration::from_secs(10))
}

fn remove_driver() -> Result<()> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    let driver = Handle::named(&manager, DRIVER, SERVICE_ALL_ACCESS)?.context("there is no driver")?;
    // It cannot be stopped as long as it guards the sensor, whose process ends
    // a moment after its service has.
    let give_up = Instant::now() + Duration::from_secs(15);
    while let Err(e) = driver.stop() {
        if Instant::now() > give_up {
            return Err(e.context("stopping the driver"));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    // SAFETY: we own the handle.
    check(unsafe { DeleteService(driver.0) }).context("removing the driver")?;
    drop(driver);
    once_free(|| fs::remove_file(folder().join(DRIVER_FILE))).context("deleting the driver's file")
}

pub fn has_driver() -> bool {
    matches!(driver_runs(), Ok(Some(_)))
}

pub fn installed() -> bool {
    let manager = Handle::manager(SC_MANAGER_CONNECT);
    manager.is_ok_and(|m| matches!(Handle::service(&m, SERVICE_QUERY_STATUS), Ok(Some(_))))
}

/// Removes the services and their programs. This PC stays enrolled.
pub fn uninstall() -> Result<()> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    Handle::service(&manager, SERVICE_QUERY_STATUS)?.context("the service is not installed")?;
    halt(&manager)?;
    for part in [Part::Guard, Part::Sensor] {
        delete(&manager, part)?;
    }
    if has_driver() {
        remove_driver()?;
    }
    let folder = folder();
    let removed = fs::remove_dir_all(folder.join("rules"))
        .and_then(|()| once_free(|| fs::remove_file(Part::Sensor.program())))
        .and_then(|()| match Part::Guard.program() {
            guard if guard.exists() => once_free(|| fs::remove_file(&guard)),
            _ => Ok(()),
        })
        .and_then(|()| fs::remove_dir(&folder));
    if let Err(e) = removed {
        eprintln!("warning: some files are left in {}: {e}", folder.display());
    }
    Ok(())
}

fn log_path(part: Part) -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base).join("edr").join(format!("{}.log", part.command()))
}

/// A service has no screen, so messages go to a file that stays small.
fn log_messages(part: Part) -> io::Result<()> {
    let path = log_path(part);
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        fs::rename(&path, path.with_extension("old.log"))?;
    }
    let file = File::options().create(true).append(true).open(path)?;
    // SAFETY: the handle stays open for the life of the process.
    check(unsafe { SetStdHandle(STD_ERROR_HANDLE, file.into_raw_handle()) })
}

type Work = fn(&Path) -> Result<()>;
static WORK: OnceLock<(Part, Work)> = OnceLock::new();
static STATUS: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static ASKED: AtomicBool = AtomicBool::new(false);
/// Held while Windows is told how we are, so that a late "runs" never follows
/// a "stops".
static STATE: Mutex<u32> = Mutex::new(0);

/// Hands control to Windows, which calls `work` with the rules folder. If
/// `bare`, that happens at once.
pub fn run(part: Part, bare: bool, work: Work) -> Result<()> {
    WORK.set((part, work)).ok();
    if bare {
        do_work(part, work);
        return Ok(());
    }
    let mut name = wide(part.name());
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends with an empty entry and outlives the call.
    check(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })
        .context("only Windows runs this command; use \"edr install\"")
}

fn report(state: u32, failed: bool) {
    let handle = STATUS.load(SeqCst);
    let mut told = STATE.lock().unwrap_or_else(|e| e.into_inner());
    if handle.is_null() || (state == SERVICE_RUNNING && matches!(*told, SERVICE_STOP_PENDING | SERVICE_STOPPED)) {
        return;
    }
    *told = state;
    let stoppable = if guard::may_stop() { SERVICE_ACCEPT_STOP } else { 0 };
    let accepted = if state == SERVICE_RUNNING { stoppable | SERVICE_ACCEPT_SHUTDOWN } else { 0 };
    let pending = state == SERVICE_STOP_PENDING;
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: if failed { ERROR_SERVICE_SPECIFIC_ERROR } else { 0 },
        dwServiceSpecificExitCode: u32::from(failed),
        dwCheckPoint: 0,
        dwWaitHint: if pending { STOP_TIME.as_millis() as u32 } else { 0 },
    };
    // SAFETY: the handle came from Windows and stays valid.
    unsafe { SetServiceStatus(handle, &status) };
}

/// Tells Windows anew whether we may be stopped.
pub fn report_running() {
    report(SERVICE_RUNNING, false);
}

unsafe extern "system" fn on_control(
    control: u32,
    _: u32,
    _: *mut core::ffi::c_void,
    _: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            ASKED.store(true, SeqCst);
            report(SERVICE_STOP_PENDING, false);
            guard::request_stop();
            live::request_stop();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        guard::WELL if WORK.get().is_some_and(|(part, _)| !guard::is_well(*part)) => ERROR_NOT_READY,
        guard::WELL => NO_ERROR,
        guard::NEWS => {
            permit::news();
            NO_ERROR
        }
        guard::CHECKED => {
            guard::was_checked();
            NO_ERROR
        }
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut windows_sys::core::PWSTR) {
    let Some(&(part, work)) = WORK.get() else { return };
    // SAFETY: the name is null-terminated and the handler is a plain function.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(wide(part.name()).as_ptr(), Some(on_control), null()) };
    if handle.is_null() {
        return;
    }
    STATUS.store(handle, SeqCst);
    report(SERVICE_RUNNING, false);
    do_work(part, work);
}

fn do_work(part: Part, work: Work) {
    log_messages(part).ok();
    guard::went_round();
    guard::saw_a_start();
    eprintln!("--- {} started, version {}", jiff::Zoned::now(), env!("CARGO_PKG_VERSION"));
    let result = prepare(part).and_then(|rules| work(&rules));
    let asked = ASKED.load(SeqCst);
    if part == Part::Sensor {
        kernel::ended_well();
    }
    match &result {
        Err(e) => eprintln!("error: {e:#}"),
        // Ending our trace session is one way to blind us.
        Ok(()) if !asked => eprintln!("warning: monitoring was ended from outside"),
        Ok(()) => {}
    }
    eprintln!("--- {} stopped", jiff::Zoned::now());
    report(SERVICE_STOPPED, !asked);
}

fn prepare(part: Part) -> Result<PathBuf> {
    // When Windows starts, its event logs may come up after us.
    if part == Part::Sensor {
        live::logs::wait_until_ready(Duration::from_secs(60));
    }
    let program = std::env::current_exe()?;
    Ok(program.parent().context("the program has no folder")?.join("rules"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_rules_replace_old_ones() {
        let base = std::env::temp_dir().join(format!("edr-service-test-{}", std::process::id()));
        let (from, to) = (base.join("from"), base.join("to"));
        fs::create_dir_all(from.join("core")).unwrap();
        fs::create_dir_all(&to).unwrap();
        fs::write(from.join("core").join("new.yml"), "new").unwrap();
        fs::write(to.join("dropped.yml"), "old").unwrap();
        replace_rules(&from, &to).unwrap();
        assert_eq!(fs::read_to_string(to.join("core").join("new.yml")).unwrap(), "new");
        assert!(!to.join("dropped.yml").exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn waits_for_the_old_program_to_let_go() {
        use std::os::windows::fs::OpenOptionsExt;
        let file = std::env::temp_dir().join(format!("edr-busy-test-{}", std::process::id()));
        fs::write(&file, "old").unwrap();
        let busy = File::options().read(true).share_mode(0).open(&file).unwrap();
        assert!(fs::write(&file, "new").is_err());
        let end = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            drop(busy);
        });
        once_free(|| fs::write(&file, "new")).unwrap();
        end.join().unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), "new");
        fs::remove_file(&file).unwrap();
    }

    #[test]
    fn program_sits_in_a_protected_folder() {
        assert!(folder().to_string_lossy().contains("Program Files"));
    }
}
