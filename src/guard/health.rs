//! Whether one of our processes runs, and how to wake or end it.

use std::io;
use std::mem::size_of;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use std::time::Duration;
use windows_sys::Wdk::System::SystemInformation::{NtQuerySystemInformation, SystemProcessInformation};
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessDebugObjectHandle};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::System::WindowsProgramming::{SYSTEM_PROCESS_INFORMATION, SYSTEM_THREAD_INFORMATION};

/// `KTHREAD_STATE` and `KWAIT_REASON`, as Windows has used them for decades.
const WAITING: u32 = 5;
const SUSPENDED: u32 = 5;
/// Each freeze needs its own wake-up call. Nobody honest makes this many.
const CALLS: usize = 200;

// Not described by Microsoft, but there since Windows XP.
#[link(name = "ntdll")]
extern "system" {
    fn NtResumeProcess(process: HANDLE) -> NTSTATUS;
    fn NtRemoveProcessDebug(process: HANDLE, debugger: HANDLE) -> NTSTATUS;
}

/// How many threads of a process are asleep because someone froze them, and
/// how many it has. `None` if there is no such process.
pub fn threads(pid: u32) -> Option<(usize, usize)> {
    // Eight-byte units keep the entries aligned.
    let mut buffer = vec![0u64; 64 * 1024];
    loop {
        let mut needed = 0;
        let size = (buffer.len() * 8) as u32;
        // SAFETY: the buffer goes with its length.
        let status =
            unsafe { NtQuerySystemInformation(SystemProcessInformation, buffer.as_mut_ptr().cast(), size, &mut needed) };
        match status {
            STATUS_INFO_LENGTH_MISMATCH => buffer.resize(needed as usize / 8 + 16 * 1024, 0),
            s if s < 0 => return None,
            _ => break,
        }
    }
    let bytes = buffer.len() * 8;
    let start = buffer.as_ptr().cast::<u8>();
    let mut at = 0;
    while at + size_of::<SYSTEM_PROCESS_INFORMATION>() <= bytes {
        // SAFETY: Windows wrote an entry here, and it lies within the buffer.
        let entry = unsafe { start.add(at).cast::<SYSTEM_PROCESS_INFORMATION>().read_unaligned() };
        if entry.UniqueProcessId as usize == pid as usize {
            let first = at + size_of::<SYSTEM_PROCESS_INFORMATION>();
            let count = entry.NumberOfThreads as usize;
            let fits = first + count * size_of::<SYSTEM_THREAD_INFORMATION>() <= bytes;
            let thread = |i: usize| {
                // SAFETY: the threads follow their process, and all fit.
                unsafe { start.add(first).cast::<SYSTEM_THREAD_INFORMATION>().add(i).read_unaligned() }
            };
            let frozen = (0..count).filter(|_| fits).map(thread);
            return Some((frozen.filter(|t| t.ThreadState == WAITING && t.WaitReason == SUSPENDED).count(), count));
        }
        if entry.NextEntryOffset == 0 {
            return None;
        }
        at += entry.NextEntryOffset as usize;
    }
    None
}

/// One of our processes. Its ID stays taken for as long as we hold this.
pub struct Process {
    handle: OwnedHandle,
    pub pid: u32,
}

impl Process {
    pub fn open(pid: u32) -> io::Result<Process> {
        let access = PROCESS_SYNCHRONIZE | PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME | PROCESS_QUERY_INFORMATION
            | PROCESS_SET_INFORMATION;
        // SAFETY: the result is checked and owned.
        unsafe {
            let raw = OpenProcess(access, 0, pid);
            if raw.is_null() { Err(io::Error::last_os_error()) } else { Ok(Process { handle: OwnedHandle::from_raw_handle(raw), pid }) }
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.handle.as_raw_handle()
    }

    /// With which code it ended, if it did.
    pub fn ended(&self) -> Option<u32> {
        let mut code = 0;
        // SAFETY: we own the handle; plain data out.
        unsafe {
            (WaitForSingleObject(self.raw(), 0) == WAIT_OBJECT_0).then(|| {
                GetExitCodeProcess(self.raw(), &mut code);
                code
            })
        }
    }

    /// Whether someone froze it, or a part of it.
    pub fn asleep(&self) -> bool {
        threads(self.pid).is_some_and(|(frozen, _)| frozen > 0)
    }

    /// Lets it go on where it was, which loses nothing. Tells whether it does.
    pub fn wake(&self) -> bool {
        self.shake_off_debugger();
        for _ in 0..CALLS {
            // SAFETY: we own the handle, which was opened for this.
            if unsafe { NtResumeProcess(self.raw()) } < 0 {
                return false;
            }
            if !self.asleep() {
                return true;
            }
        }
        false
    }

    /// A debugger can hold a process still, and keep it from ending.
    fn shake_off_debugger(&self) {
        let (mut debugger, mut n): (HANDLE, u32) = (null_mut(), 0);
        // SAFETY: plain data out, and what we get is ours to close.
        unsafe {
            let size = size_of::<HANDLE>() as u32;
            let status =
                NtQueryInformationProcess(self.raw(), ProcessDebugObjectHandle, (&raw mut debugger).cast(), size, &mut n);
            if status >= 0 && !debugger.is_null() {
                NtRemoveProcessDebug(self.raw(), debugger);
                CloseHandle(debugger);
            }
        }
    }

    /// Ends it and waits until it is gone.
    pub fn end(&self, patience: Duration) -> io::Result<()> {
        self.shake_off_debugger();
        // SAFETY: we own the handle.
        unsafe {
            let ended = TerminateProcess(self.raw(), 1) != 0;
            let error = io::Error::last_os_error();
            match WaitForSingleObject(self.raw(), patience.as_millis() as u32) {
                WAIT_OBJECT_0 => Ok(()),
                _ if ended => Err(io::Error::other("Windows has not ended it yet")),
                _ => Err(error),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(process: HANDLE) -> NTSTATUS;
    }

    #[test]
    fn a_frozen_process_is_noticed_and_goes_on() {
        // Waits for text that never comes.
        let mut child = Command::new("cmd.exe").arg("/k").stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
        let process = Process::open(child.id()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(!process.asleep());
        assert!(process.wake(), "waking someone who is awake does no harm");
        for _ in 0..3 {
            // SAFETY: we own the handle.
            assert!(unsafe { NtSuspendProcess(process.raw()) } >= 0);
        }
        assert!(process.asleep());
        assert!(process.wake(), "however often it was frozen");
        assert!(!process.asleep());
        assert_eq!(process.ended(), None);
        process.end(Duration::from_secs(5)).unwrap();
        assert_eq!(process.ended(), Some(1));
        child.wait().unwrap();
    }

    #[test]
    fn counts_our_own_threads() {
        let (frozen, all) = threads(std::process::id()).unwrap();
        assert!(frozen == 0 && all >= 2, "{frozen} of {all}");
        assert_eq!(threads(u32::MAX - 1), None);
    }
}
