//! Talks to the PIDboss driver in the Windows kernel, if this machine has it.
//! Everything else works without it.
//!
//! The driver's side is `driver/src/layout.rs`; change both together.

use super::quarantine::{self, Item};
use super::home;
use crate::service;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Mutex;
use std::time::Duration;
use windows_sys::Win32::System::IO::DeviceIoControl;

const VERSION: u32 = 1;
const STATUS: u32 = 0x22 << 16 | 0x800 << 2;
const BLOCK: u32 = 0x22 << 16 | 0x801 << 2;
const GUARD: u32 = 0x22 << 16 | 0x802 << 2;
/// The driver has room for this many.
const MAX_BLOCKED: usize = 256;

pub const NEEDED: &str = "That machine runs in user mode. Blocking programs needs kernel mode.";
/// A driver that has not brought Windows down by then is taken to be fine.
const PROVEN: Duration = Duration::from_secs(120);

/// The connection to the driver, once there is one.
static DRIVER: Mutex<Option<File>> = Mutex::new(None);
/// Why there is none, although there should be.
static TROUBLE: Mutex<Option<String>> = Mutex::new(None);
/// Held while the list of blocked programs changes.
static LIST: Mutex<()> = Mutex::new(());

fn ask(driver: &File, what: u32, input: &[u8], output: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    // SAFETY: both buffers go with their lengths, and the call waits.
    let ok = unsafe {
        DeviceIoControl(
            driver.as_raw_handle(), what, input.as_ptr().cast(), input.len() as u32, output.as_mut_ptr().cast(),
            output.len() as u32, &mut n, null_mut(),
        )
    };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

/// There from just before the driver starts until it has proven itself.
fn note() -> PathBuf {
    home().join("driver-starting")
}

/// Starts the driver. `false` if this PC has none.
///
/// A bad driver stops the whole PC, and would do so again at each start. So a
/// note is left before. If it is still there and the driver does not run, then
/// the PC went down, and the driver stays off.
pub fn start_driver() -> Result<bool> {
    let Some(runs) = service::driver_runs()? else { return Ok(false) };
    if !runs {
        start_noted(&note(), service::start_driver)?;
    }
    Ok(true)
}

fn start_noted(note: &Path, start: impl FnOnce() -> Result<()>) -> Result<()> {
    if note.exists() {
        bail!(
            "it is left off, because this PC went down soon after the driver was started. \
             To try it again: edr mode kernel"
        );
    }
    // On the disk before anything can go wrong.
    File::create(note).and_then(|f| f.sync_all()).context("leaving a note before the driver starts")?;
    // Windows only refused it. That is no danger.
    start().inspect_err(|_| forget(note))
}

fn forget(note: &Path) {
    if let Err(e) = fs::remove_file(note) {
        if e.kind() != io::ErrorKind::NotFound {
            eprintln!("warning: {} could not be removed: {e}", note.display());
        }
    }
}

/// Someone wants the driver to be tried again.
pub fn trust_again() -> Result<()> {
    match fs::remove_file(note()) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e).context("forgetting the earlier trouble with the driver"),
        _ => Ok(()),
    }
}

/// The sensor ends in good order, so the driver has not brought the PC down.
pub fn ended_well() {
    if DRIVER.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
        forget(&note());
    }
}

/// Starts the driver if this PC is in kernel mode, tells it what to block and
/// has it guard this process.
pub fn begin() -> Result<()> {
    let result = connect();
    *TROUBLE.lock().unwrap_or_else(|e| e.into_inner()) = result.as_ref().err().map(|e| format!("{e:#}"));
    result
}

fn connect() -> Result<()> {
    if !start_driver()? {
        return Ok(());
    }
    std::thread::spawn(|| {
        std::thread::sleep(PROVEN);
        forget(&note());
    });
    let driver = OpenOptions::new().read(true).write(true).open(r"\\.\PIDboss").context("reaching the driver")?;
    let status = read_status(&driver)?;
    ensure!(status.version == VERSION, "the driver is version {}, not {VERSION}", status.version);
    ask(&driver, GUARD, &[1], &mut []).context("having the driver guard the sensor")?;
    *DRIVER.lock().unwrap_or_else(|e| e.into_inner()) = Some(driver);
    send(&blocked()?)
}

struct Status {
    version: u32,
    programs: u32,
    guarded: u32,
    refused: u64,
    fended: u64,
}

fn read_status(driver: &File) -> Result<Status> {
    let mut b = [0u8; 32];
    ensure!(ask(driver, STATUS, &[], &mut b)? == b.len(), "the driver gave a strange answer");
    let small = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    let large = |at: usize| u64::from(small(at)) | u64::from(small(at + 4)) << 32;
    Ok(Status { version: small(0), programs: small(4), guarded: small(8), refused: large(16), fended: large(24) })
}

/// Why the driver does not work, although this PC is in kernel mode.
pub fn trouble() -> Option<String> {
    TROUBLE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// For the portal. Null in user mode.
pub fn status() -> Value {
    let driver = DRIVER.lock().unwrap_or_else(|e| e.into_inner());
    match driver.as_ref().map(read_status) {
        Some(Ok(s)) => json!({
            "programs": s.programs, "refused": s.refused, "fended": s.fended,
            "guarded": s.guarded == std::process::id(),
        }),
        _ => Value::Null,
    }
}

fn file() -> PathBuf {
    home().join("blocked.json")
}

/// The programs that must not start.
pub fn blocked() -> Result<Vec<Item>> {
    match fs::read(file()) {
        Ok(text) => serde_json::from_slice(&text).context("reading the list of blocked programs"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).context("reading the list of blocked programs"),
    }
}

/// Size and SHA-256 of each, as the driver reads them.
fn pack(items: &[Item]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(items.len() * 40);
    for item in items {
        let hex = item.sha256.as_bytes();
        ensure!(hex.len() == 64 && hex.is_ascii(), "{} has no proper fingerprint", item.path);
        out.extend(item.size.to_le_bytes());
        for i in 0..32 {
            out.push(u8::from_str_radix(&item.sha256[2 * i..2 * i + 2], 16)?);
        }
    }
    Ok(out)
}

fn send(items: &[Item]) -> Result<()> {
    let driver = DRIVER.lock().unwrap_or_else(|e| e.into_inner());
    let Some(driver) = driver.as_ref() else { bail!(NEEDED) };
    ask(driver, BLOCK, &pack(items)?, &mut []).context("telling the driver what to block")?;
    Ok(())
}

/// The driver first: what it refuses must not be on the list after a restart.
fn change(items: &[Item]) -> Result<()> {
    send(items)?;
    let (new, list) = (file().with_extension("new"), file());
    fs::write(&new, serde_json::to_vec_pretty(items)?)?;
    fs::rename(&new, &list).context("keeping the list of blocked programs")
}

/// Keeps a program from starting, wherever its file lies and whatever its name.
pub fn block(path: &str) -> Result<Item> {
    let _changing = LIST.lock().unwrap_or_else(|e| e.into_inner());
    let item = quarantine::blockable(path, &super::folder())?;
    let mut items = blocked()?;
    if !items.iter().any(|i| i.sha256 == item.sha256) {
        ensure!(items.len() < MAX_BLOCKED, "{MAX_BLOCKED} programs are blocked already; allow some again first.");
        items.push(item.clone());
    }
    change(&items)?;
    Ok(item)
}

pub fn unblock(sha256: &str) -> Result<Item> {
    let _changing = LIST.lock().unwrap_or_else(|e| e.into_inner());
    let mut items = blocked()?;
    let at = items.iter().position(|i| i.sha256 == sha256).context("It is not blocked any more.")?;
    let item = items.remove(at);
    change(&items)?;
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_driver_that_brings_the_pc_down_is_not_started_again() {
        let note = std::env::temp_dir().join(format!("edr-driver-note-{}", std::process::id()));
        // Windows refuses it: nothing went down, so it may be tried again.
        assert!(start_noted(&note, || bail!("not signed")).is_err());
        assert!(!note.exists());
        // The note is there while it starts, and stays until it has proven itself.
        start_noted(&note, || { assert!(note.exists()); Ok(()) }).unwrap();
        let again = start_noted(&note, || panic!("must not start")).unwrap_err().to_string();
        assert!(again.contains("edr mode kernel"), "{again}");
        forget(&note);
        start_noted(&note, || Ok(())).unwrap();
        forget(&note);
        forget(&note);
    }

    #[test]
    fn programs_are_packed_as_the_driver_reads_them() {
        let item = |sha256: String| Item { id: "".into(), path: "a".into(), sha256, size: 0x0102, created: 0, modified: 0 };
        let packed = pack(&[item("00ff".to_string() + &"10".repeat(30)), item("ab".repeat(32))]).unwrap();
        assert_eq!(packed.len(), 80);
        assert_eq!(packed[..11], [2, 1, 0, 0, 0, 0, 0, 0, 0, 0xff, 0x10]);
        assert!(packed[48..].iter().all(|b| *b == 0xab));
        assert!(pack(&[item("abc".into())]).is_err());
        assert!(pack(&[item("é".repeat(32))]).is_err());
    }
}
