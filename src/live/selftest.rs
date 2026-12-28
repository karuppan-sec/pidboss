//! Proves on this machine that every kind of event really arrives: a helper
//! process does a few harmless things and we check that each was seen.

use super::windows::wide;
use super::{logs, Live};
use crate::event::Event;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary};
use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

/// Hidden command that makes this program act as the helper.
pub const HELPER: &str = "self-test-helper";
const NAME: &str = "edr-self-test";
const HOST: &str = "edr-self-test.invalid";
/// Comes with every Windows, and nothing else in the helper needs it.
const LIBRARY: &str = r"\system32\msimg32.dll";
/// Ends the helper's command line, far behind where Windows' event stops.
const TAIL: &str = "edr-self-test-tail";
/// Windows hands over events about once a second, but on a busy PC a program
/// start or a name lookup can take several.
const PATIENCE: Duration = Duration::from_secs(30);

pub type Test = fn(&Event) -> bool;

fn has(e: &Event, field: &str, part: &str) -> bool {
    e.text(field).is_some_and(|t| t.to_lowercase().contains(part))
}

/// What is checked, the kind of event that proves it, and what it must say.
pub const CHECKS: [(&str, &str, Test); 18] = [
    ("program start, with command line", "process_creation", |e| {
        has(e, "CommandLine", HELPER) && has(e, "Image", r":\") && has(e, "User", r"\")
    }),
    ("long command line, to its end", "process_creation", |e| has(e, "CommandLine", TAIL)),
    ("program exit", "process_termination", |_| true),
    ("network connection made", "network_connection", |e| {
        has(e, "Protocol", "tcp") && has(e, "Initiated", "true") && has(e, "DestinationIp", "127.0.0.1")
    }),
    ("network connection received", "network_connection", |e| has(e, "Initiated", "false")),
    ("datagram sent", "network_connection", |e| has(e, "Protocol", "udp") && has(e, "DestinationIp", "127.0.0.1")),
    ("name lookup", "dns_query", |e| has(e, "QueryName", HOST)),
    ("file created", "file_event", |e| has(e, "TargetFilename", "edr-self-test.txt")),
    ("file opened", "file_access", |e| has(e, "FileName", "edr-self-test.txt")),
    ("file renamed, with old name", "file_rename", |e| {
        has(e, "SourceFilename", "edr-self-test.txt") && has(e, "TargetFilename", "edr-self-test.new")
    }),
    ("file deleted", "file_delete", |e| has(e, "TargetFilename", "edr-self-test.new")),
    ("registry key created", "registry_add", |e| has(e, "TargetObject", NAME)),
    ("registry value set, with data", "registry_set", |e| {
        has(e, "TargetObject", r"edr-self-test\value") && has(e, "Details", "dword (0x00000005)")
    }),
    ("registry key deleted", "registry_delete", |e| has(e, "TargetObject", NAME)),
    ("library loaded", "image_load", |e| has(e, "ImageLoaded", LIBRARY)),
    ("another program opened, with rights", "process_access", |e| {
        has(e, "TargetProcessId", "") && has(e, "GrantedAccess", "0x1410")
    }),
    ("Windows event log record", "service:application", |e| has(e, "Provider_Name", NAME)),
    ("PowerShell start, from its own log", "ps_classic_start", |e| has(e, "Data", NAME)),
];

/// What to start this program with to make it the helper. The long part must
/// not begin with a dash, or it would be taken for an option.
pub fn helper_arguments() -> [String; 2] {
    [HELPER.into(), format!("{}{TAIL}", "x".repeat(2_000))]
}

/// Runs the test and returns what was checked and whether it was seen.
pub fn run() -> Result<Vec<(&'static str, bool)>> {
    let mut live = Live::start(&CHECKS.iter().map(|c| c.1.to_string()).collect::<HashSet<_>>())?;
    // Some things can be looked up only while the helper lives, so it must not
    // start before events arrive.
    let start = Instant::now();
    while live.wait().is_none() && start.elapsed() < PATIENCE && !live.stopping() {}
    let mut helper = Command::new(std::env::current_exe()?)
        .args(helper_arguments())
        .stdin(Stdio::null())
        .spawn()
        .context("starting the helper")?;
    let pid = helper.id();
    let mut seen = [false; CHECKS.len()];
    let start = Instant::now();
    while seen.contains(&false) && start.elapsed() < PATIENCE && !live.stopping() {
        let Some(event) = live.wait() else { continue };
        // Log records are not tied to the helper itself.
        let from_log = !super::supplies(&event.category);
        let actor = event.number("ProcessId").or_else(|| event.number("SourceProcessId"));
        if !from_log && actor != Some(pid) {
            continue;
        }
        for (seen, (_, category, test)) in seen.iter_mut().zip(&CHECKS) {
            *seen |= event.category == *category && test(&event);
        }
    }
    let status = helper.wait()?;
    live.stop()?;
    if !status.success() {
        eprintln!("warning: the helper could not do everything ({status})");
    }
    Ok(CHECKS.iter().map(|c| c.0).zip(seen).collect())
}

/// What the helper does. It cleans up after itself.
pub fn helper() -> Result<()> {
    let folder = std::env::temp_dir();
    let (file, renamed) = (folder.join("edr-self-test.txt"), folder.join("edr-self-test.new"));
    fs::write(&file, "test")?;
    fs::rename(&file, &renamed)?;
    fs::remove_file(&renamed)?;

    // SAFETY: valid text and data in, results checked, and the key is closed.
    unsafe {
        let path = wide(r"Software\edr-self-test");
        let mut key: HKEY = null_mut();
        let code = RegCreateKeyExW(
            HKEY_CURRENT_USER, path.as_ptr(), 0, null(), 0, KEY_ALL_ACCESS, null(), &mut key, null_mut(),
        );
        anyhow::ensure!(code == 0, "creating a registry key failed with error {code}");
        let data = 5u32.to_le_bytes();
        RegSetValueExW(key, wide("value").as_ptr(), 0, REG_DWORD, data.as_ptr(), 4);
        // Time for the watcher to look up what was written.
        std::thread::sleep(Duration::from_secs(3));
        RegDeleteKeyW(HKEY_CURRENT_USER, path.as_ptr());
        RegCloseKey(key);
    }

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let _out = TcpStream::connect(listener.local_addr()?)?;
    listener.accept()?;
    let datagrams = UdpSocket::bind("127.0.0.1:0")?;
    datagrams.send_to(b"test", datagrams.local_addr()?)?;
    logs::write_test_record(NAME)?;
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut shell = Command::new(Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", "$null = 'edr-self-test'"])
        .stdin(Stdio::null())
        .spawn()?;
    // SAFETY: valid text in. What is loaded or opened is closed again.
    unsafe {
        let library = LoadLibraryW(wide(&format!("{}{LIBRARY}", root.to_string_lossy())).as_ptr());
        FreeLibrary(library);
        let opened = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, shell.id());
        CloseHandle(opened);
        anyhow::ensure!(!library.is_null() && !opened.is_null(), "loading a library or opening PowerShell failed");
    }
    anyhow::ensure!(shell.wait()?.success(), "PowerShell failed");

    // Names ending in .invalid never exist, so this is meant to fail.
    let _ = (HOST, 80).to_socket_addrs();
    Ok(())
}
