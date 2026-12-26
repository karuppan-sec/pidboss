//! Runs the sensor as a Windows service: it starts with the PC, and Windows
//! starts it again whenever it ends without being asked to.

use crate::live;
use anyhow::{bail, Context, Result};
use std::fs::{self, File};
use std::io;
use std::os::windows::io::IntoRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering::SeqCst};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Console::{SetStdHandle, STD_ERROR_HANDLE};
use windows_sys::Win32::System::Services::*;

const NAME: &str = "EdrSensor";
const TITLE: &str = "PIDboss sensor";
const ABOUT: &str = "Watches this PC for signs of an attack and reports them to the PIDboss server.";
/// What the service runs `edr.exe` with.
pub const COMMAND: &str = "service";
/// The last report to the server may take this long.
const STOP_TIME: Duration = Duration::from_secs(40);
const MAX_LOG_BYTES: u64 = 1024 * 1024;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Closes a service handle when dropped.
struct Handle(SC_HANDLE);

impl Handle {
    fn new(raw: SC_HANDLE) -> io::Result<Handle> {
        if raw.is_null() { Err(io::Error::last_os_error()) } else { Ok(Handle(raw)) }
    }

    fn manager(access: u32) -> io::Result<Handle> {
        // SAFETY: plain call; the result is checked.
        Handle::new(unsafe { OpenSCManagerW(null(), null(), access) })
    }

    /// Our service, or `None` if it is not installed.
    fn service(manager: &Handle, access: u32) -> io::Result<Option<Handle>> {
        // SAFETY: the name is null-terminated.
        match Handle::new(unsafe { OpenServiceW(manager.0, wide(NAME).as_ptr(), access) }) {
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

/// Only administrators can change files here. A service has full rights, so
/// its program must not sit where any other program could replace it.
pub fn folder() -> PathBuf {
    let base = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    PathBuf::from(base).join("edr")
}

/// Copies this program and the rules to [`folder`] and starts the service.
/// Replaces an earlier version.
pub fn install(rules: &Path) -> Result<PathBuf> {
    let manager = Handle::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)
        .context("installing needs a terminal that runs as administrator")?;
    let old = Handle::service(&manager, SERVICE_ALL_ACCESS)?;
    if let Some(service) = &old {
        service.stop()?;
    }
    let folder = folder();
    let program = folder.join("edr.exe");
    let this = std::env::current_exe()?;
    if this.canonicalize()? == program.canonicalize().unwrap_or_default() {
        bail!("run the new edr.exe, not the installed one");
    }
    fs::create_dir_all(&folder).with_context(|| format!("creating {}", folder.display()))?;
    once_free(|| fs::copy(&this, &program)).with_context(|| format!("writing {}", program.display()))?;
    replace_rules(rules, &folder.join("rules"))?;

    let command = wide(&format!("\"{}\" {COMMAND}", program.display()));
    let (name, title) = (wide(NAME), wide(TITLE));
    // SAFETY: all texts are null-terminated and outlive the calls. Without an
    // account name, Windows uses its own system account.
    let service = unsafe {
        match old {
            Some(service) => {
                check(ChangeServiceConfigW(
                    service.0, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                    command.as_ptr(), null(), null_mut(), null(), null(), null(), title.as_ptr(),
                ))?;
                service
            }
            None => Handle::new(CreateServiceW(
                manager.0, name.as_ptr(), title.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, command.as_ptr(), null(), null_mut(), null(),
                null(), null(),
            ))
            .context("creating the service")?,
        }
    };
    configure(&service).context("setting up automatic restarts")?;
    // SAFETY: no arguments are passed.
    check(unsafe { StartServiceW(service.0, 0, null()) }).context("starting the service")?;
    service.wait_for(SERVICE_RUNNING, Duration::from_secs(30))?;
    // It reports as running before it has loaded its rules.
    std::thread::sleep(Duration::from_secs(5));
    if service.state()? != SERVICE_RUNNING {
        bail!("the service stopped again; see {}", log_path().display());
    }
    Ok(folder)
}

fn configure(service: &Handle) -> io::Result<()> {
    let mut about = wide(ABOUT);
    let about = SERVICE_DESCRIPTIONW { lpDescription: about.as_mut_ptr() };
    // The last delay repeats for as long as it keeps failing.
    let mut restarts =
        [5_000, 30_000, 60_000].map(|ms| SC_ACTION { Type: SC_ACTION_RESTART, Delay: ms });
    let actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 24 * 60 * 60,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: restarts.len() as u32,
        lpsaActions: restarts.as_mut_ptr(),
    };
    // Also restart after an orderly end that nobody asked for.
    let always = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    // SAFETY: each structure matches its level and outlives the call.
    unsafe {
        check(ChangeServiceConfig2W(service.0, SERVICE_CONFIG_DESCRIPTION, (&raw const about).cast()))?;
        check(ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const actions).cast()))?;
        check(ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, (&raw const always).cast()))
    }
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

/// Removes the service and its program. This PC stays enrolled.
pub fn uninstall() -> Result<()> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    let service = Handle::service(&manager, SERVICE_ALL_ACCESS)
        .context("uninstalling needs a terminal that runs as administrator")?
        .context("the service is not installed")?;
    service.stop()?;
    // SAFETY: we own the handle.
    check(unsafe { DeleteService(service.0) }).context("removing the service")?;
    let folder = folder();
    let removed = fs::remove_dir_all(folder.join("rules"))
        .and_then(|()| once_free(|| fs::remove_file(folder.join("edr.exe"))))
        .and_then(|()| fs::remove_dir(&folder));
    if let Err(e) = removed {
        eprintln!("warning: some files are left in {}: {e}", folder.display());
    }
    Ok(())
}

fn log_path() -> PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into());
    PathBuf::from(base).join("edr").join("service.log")
}

/// A service has no screen, so messages go to a file that stays small.
fn log_messages() -> io::Result<()> {
    let path = log_path();
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        fs::rename(&path, path.with_extension("old.log"))?;
    }
    let file = File::options().create(true).append(true).open(path)?;
    // SAFETY: the handle stays open for the life of the process.
    check(unsafe { SetStdHandle(STD_ERROR_HANDLE, file.into_raw_handle()) })
}

type Work = fn(&Path) -> Result<()>;
static WORK: OnceLock<Work> = OnceLock::new();
static STATUS: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static ASKED: AtomicBool = AtomicBool::new(false);

/// Hands control to Windows, which calls `work` with the rules folder.
pub fn run(work: Work) -> Result<()> {
    WORK.set(work).ok();
    let mut name = wide(NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends with an empty entry and outlives the call.
    check(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) })
        .context("only Windows runs this command; use \"edr install\"")
}

fn report(state: u32, failed: bool) {
    let accepted = if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 };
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
    unsafe { SetServiceStatus(STATUS.load(SeqCst), &status) };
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
            live::request_stop();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut windows_sys::core::PWSTR) {
    // SAFETY: the name is null-terminated and the handler is a plain function.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), Some(on_control), null()) };
    if handle.is_null() {
        return;
    }
    STATUS.store(handle, SeqCst);
    report(SERVICE_RUNNING, false);
    log_messages().ok();
    eprintln!("--- {} started, version {}", jiff::Zoned::now(), env!("CARGO_PKG_VERSION"));
    let result = work();
    let asked = ASKED.load(SeqCst);
    match &result {
        Err(e) => eprintln!("error: {e:#}"),
        // Ending our trace session is one way to blind us.
        Ok(()) if !asked => eprintln!("warning: monitoring was ended from outside"),
        Ok(()) => {}
    }
    eprintln!("--- {} stopped", jiff::Zoned::now());
    report(SERVICE_STOPPED, !asked);
}

fn work() -> Result<()> {
    // When Windows starts, its event logs may come up after us.
    live::logs::wait_until_ready(Duration::from_secs(60));
    let program = std::env::current_exe()?;
    let rules = program.parent().context("the program has no folder")?.join("rules");
    WORK.get().context("nothing to run")?(&rules)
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
