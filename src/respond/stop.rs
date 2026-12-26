//! Ends a process, if it is still the one that was meant.

use anyhow::{bail, Result};
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::Threading::*;

/// Without these, Windows itself goes down or signs everyone out.
const NEVER: [&str; 7] =
    ["smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe"];
/// Clocks and rounding differ a little between events and this check.
const TOLERANCE_MS: u64 = 1_000;
/// New children can appear while we stop the ones we found.
const ROUNDS: usize = 4;
const MAX_CHILDREN: usize = 500;

struct Target {
    handle: OwnedHandle,
    pid: u32,
    image: String,
    created: u64,
}

fn open(pid: u32) -> io::Result<Target> {
    let access = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    // SAFETY: the result is checked and owned. The buffer and its length match,
    // and the times are plain data.
    unsafe {
        let raw = OpenProcess(access, 0, pid);
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        let handle = OwnedHandle::from_raw_handle(raw);
        let (mut buf, mut n) = ([0u16; 1024], 1024);
        if QueryFullProcessImageNameW(raw, 0, buf.as_mut_ptr(), &mut n) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut t: [FILETIME; 4] = std::mem::zeroed();
        let [created, a, b, c] = &mut t;
        if GetProcessTimes(raw, created, a, b, c) == 0 {
            return Err(io::Error::last_os_error());
        }
        let ticks = u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime);
        // From 1601 in units of 100 nanoseconds to 1970 in milliseconds.
        let created = (ticks / 10_000).saturating_sub(11_644_473_600_000);
        Ok(Target { handle, pid, image: String::from_utf16_lossy(&buf[..n as usize]), created })
    }
}

impl Target {
    /// Why this one must keep running, if so.
    fn untouchable(&self) -> Option<&'static str> {
        let name = self.image.rsplit('\\').next().unwrap_or("").to_lowercase();
        let mut critical = 0;
        // SAFETY: we own the handle; plain data out.
        unsafe { IsProcessCritical(self.handle.as_raw_handle(), &mut critical) };
        if self.pid == std::process::id() {
            Some("that is the PIDboss sensor itself")
        } else if critical != 0 || NEVER.contains(&name.as_str()) {
            Some("Windows cannot run without it")
        } else {
            None
        }
    }

    fn end(&self) -> io::Result<()> {
        // SAFETY: we own the handle.
        unsafe {
            let ended = TerminateProcess(self.handle.as_raw_handle(), 1) != 0;
            let error = io::Error::last_os_error();
            // It may have ended by itself in the meantime, which is as good.
            match WaitForSingleObject(self.handle.as_raw_handle(), if ended { 5_000 } else { 0 }) {
                WAIT_OBJECT_0 => Ok(()),
                _ if ended => Err(io::Error::other("Windows has not ended it within 5 seconds")),
                _ => Err(error),
            }
        }
    }
}

/// Process IDs and the IDs of their parents.
fn running() -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    // SAFETY: the snapshot is owned, and the entry's size is set as required.
    unsafe {
        let raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if raw == INVALID_HANDLE_VALUE {
            return out;
        }
        let snapshot = OwnedHandle::from_raw_handle(raw);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
        while more != 0 {
            out.push((entry.th32ProcessID, entry.th32ParentProcessID));
            more = Process32NextW(snapshot.as_raw_handle(), &mut entry);
        }
    }
    out
}

/// Stops the process that had this ID and image at the time `seen`. Returns
/// the names of all that were stopped.
pub fn stop(pid: u32, image: &str, seen: u64, children: bool) -> Result<Vec<String>> {
    if pid <= 4 {
        bail!("Refused: that is Windows itself.");
    }
    let target = match open(pid) {
        Ok(target) => target,
        Err(e) if e.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => bail!("It has already ended."),
        Err(e) => bail!("Windows does not allow it: {e}"),
    };
    // A new owner of the same ID started later.
    if target.created > seen + TOLERANCE_MS {
        bail!("It has already ended. Another program uses its process ID now.");
    }
    if !target.image.eq_ignore_ascii_case(image) {
        bail!("Refused: process {pid} is {}, not {image}.", target.image);
    }
    if let Some(reason) = target.untouchable() {
        bail!("Refused: {reason}.");
    }
    if let Err(e) = target.end() {
        bail!("Windows did not end it: {e}");
    }
    let mut stopped = vec![target];
    for _ in 0..if children { ROUNDS } else { 0 } {
        let before = stopped.len();
        let all = running();
        let mut i = 0;
        while i < stopped.len() && stopped.len() < MAX_CHILDREN {
            let (parent, since) = (stopped[i].pid, stopped[i].created);
            for (pid, _) in all.iter().filter(|(pid, by)| *by == parent && *pid > 4) {
                if stopped.iter().any(|t| t.pid == *pid) {
                    continue;
                }
                let Ok(child) = open(*pid) else { continue };
                // Older than its parent means that the parent's ID was reused.
                if child.created >= since && child.untouchable().is_none() && child.end().is_ok() {
                    stopped.push(child);
                }
            }
            i += 1;
        }
        if stopped.len() == before {
            break;
        }
    }
    Ok(stopped.iter().map(|t| format!("{} ({})", t.image, t.pid)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
    }

    /// Waits for half a minute unless stopped.
    fn sleeper(through_cmd: bool) -> (Child, String) {
        let system = std::env::var("SystemRoot").unwrap() + r"\System32\";
        let ping = format!("{system}PING.EXE");
        let mut command = if through_cmd {
            let mut c = Command::new(format!("{system}cmd.exe"));
            c.args(["/c", &ping, "-n", "30", "127.0.0.1"]);
            c
        } else {
            let mut c = Command::new(&ping);
            c.args(["-n", "30", "127.0.0.1"]);
            c
        };
        let child = command.stdout(Stdio::null()).spawn().unwrap();
        let image = open(child.id()).unwrap().image;
        (child, image)
    }

    #[test]
    fn only_the_process_that_was_meant_is_stopped() {
        let (mut child, image) = sleeper(false);
        let why = |r: Result<Vec<String>>| r.unwrap_err().to_string();
        assert!(why(stop(child.id(), r"C:\other.exe", now(), false)).contains("not C:"));
        assert!(why(stop(child.id(), &image, now() - 60_000, false)).contains("already ended"));
        assert!(child.try_wait().unwrap().is_none(), "still runs");
        assert_eq!(stop(child.id(), &image.to_uppercase(), now(), false).unwrap().len(), 1);
        child.wait().unwrap();
    }

    #[test]
    fn children_are_stopped_too() {
        let (mut child, image) = sleeper(true);
        let begun = std::time::Instant::now();
        while !running().iter().any(|(_, parent)| *parent == child.id()) {
            assert!(begun.elapsed().as_secs() < 10);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let stopped = stop(child.id(), &image, now(), true).unwrap();
        assert!(stopped.iter().any(|s| s.to_lowercase().contains("ping.exe")), "{stopped:?}");
        child.wait().unwrap();
    }

    #[test]
    fn windows_and_the_sensor_are_never_stopped() {
        assert!(stop(4, "System", now(), false).is_err());
        let me = open(std::process::id()).unwrap();
        assert!(stop(me.pid, &me.image, now(), true).unwrap_err().to_string().contains("sensor itself"));
    }
}
