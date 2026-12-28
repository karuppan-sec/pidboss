//! Questions we ask Windows about files, processes, accounts and registry keys
//! to complete an event.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::LazyLock;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use windows_sys::Wdk::Foundation::NtQueryObject;
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE};
use windows_sys::Win32::System::ProcessStatus::K32GetMappedFileNameW;
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Threading::*;

/// Registry data longer than this is not read. No rule needs more.
const MAX_VALUE_BYTES: usize = 32 * 1024;
/// Command lines have at most 32,767 characters.
const MAX_COMMAND_BYTES: usize = 65 * 1024;

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Text up to the first null.
fn narrow(text: &[u16]) -> String {
    let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
    String::from_utf16_lossy(&text[..end])
}

/// Closes a handle when dropped.
struct Handle(HANDLE);

impl Handle {
    fn process(pid: u32, access: u32) -> Option<Handle> {
        // SAFETY: plain call; the result is checked.
        let h = unsafe { OpenProcess(access, 0, pid) };
        (!h.is_null()).then_some(Handle(h))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        unsafe { CloseHandle(self.0) };
    }
}

/// Drive letters and the devices behind them.
pub fn drives() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in 'A'..='Z' {
        let drive = format!("{letter}:");
        let mut buf = [0u16; 512];
        // SAFETY: the buffer and its length match.
        let n = unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), buf.as_mut_ptr(), 512) };
        if n > 0 {
            out.push((narrow(&buf), drive));
        }
    }
    out
}

/// The long name of a file or folder whose path may end in an 8.3 short name,
/// such as `Program Files` for `C:\PROGRA~1`.
fn long_name(path: &str) -> Option<String> {
    // Without this prefix, Windows refuses paths of more than 260 characters.
    let path = wide(&format!(r"\\?\{path}"));
    // SAFETY: plain data out, the result is checked, and the search is closed.
    unsafe {
        let mut found: WIN32_FIND_DATAW = zeroed();
        let search = FindFirstFileW(path.as_ptr(), &mut found);
        if search == INVALID_HANDLE_VALUE {
            return None;
        }
        FindClose(search);
        Some(narrow(&found.cFileName))
    }
}

/// Asks for long names, but not for ever: any user can lock a folder so that
/// listing it has to wait.
#[derive(Default)]
pub struct Folders {
    patience: Patience,
    /// Names we did not learn because of that.
    pub refused: u64,
}

impl Folders {
    pub fn long_name(&mut self, path: &str) -> Option<String> {
        let folder = &path[..path.rfind('\\').unwrap_or(0)];
        let path = path.to_string();
        let answer = self.patience.ask(folder, move || long_name(&path));
        self.refused += u64::from(answer.is_err());
        answer.ok().flatten()
    }
}

/// Full path of a running process.
pub fn process_image(pid: u32) -> Option<String> {
    let process = Handle::process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    image_of(&process)
}

fn image_of(process: &Handle) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut n = buf.len() as u32;
    // SAFETY: the buffer and its length match.
    let ok = unsafe { QueryFullProcessImageNameW(process.0, 0, buf.as_mut_ptr(), &mut n) };
    (ok != 0).then(|| narrow(&buf))
}

/// The whole command line of a running process.
pub fn command_line(pid: u32) -> Option<String> {
    let process = Handle::process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut size = 0;
    // SAFETY: given no room, Windows only says how much it needs.
    unsafe { NtQueryInformationProcess(process.0, ProcessCommandLineInformation, null_mut(), 0, &mut size) };
    if (size as usize) < size_of::<UNICODE_STRING>() || size as usize > MAX_COMMAND_BYTES {
        return None;
    }
    // Numbers of eight bytes, because the structure must be aligned like them.
    let mut answer = vec![0u64; (size as usize).div_ceil(8)];
    // SAFETY: the buffer has room for `size` bytes. On success it starts with a
    // UNICODE_STRING whose text follows in the same buffer.
    unsafe {
        let room = answer.as_mut_ptr().cast();
        if NtQueryInformationProcess(process.0, ProcessCommandLineInformation, room, size, &mut size) < 0 {
            return None;
        }
        let text = &*answer.as_ptr().cast::<UNICODE_STRING>();
        if text.Buffer.is_null() {
            return None;
        }
        let units = std::slice::from_raw_parts(text.Buffer, usize::from(text.Length) / 2);
        Some(String::from_utf16_lossy(units))
    }
}

/// Lets only administrators and Windows itself open a folder.
pub fn restrict_to_administrators(folder: &Path) -> io::Result<()> {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let status = Command::new(Path::new(&root).join(r"System32\icacls.exe"))
        .arg(folder)
        .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"])
        .stdout(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("cannot restrict access to {}", folder.display())))
    }
}

/// Processor time this program has used so far.
pub fn cpu_time() -> Duration {
    // SAFETY: plain data out.
    let [_, _, kernel, user] = unsafe {
        let mut t: [FILETIME; 4] = zeroed();
        let [a, b, c, d] = &mut t;
        GetProcessTimes(GetCurrentProcess(), a, b, c, d);
        t
    };
    let ticks = |t: FILETIME| (t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64;
    Duration::from_nanos((ticks(kernel) + ticks(user)) * 100)
}

/// `DOMAIN\name` for a SID such as `S-1-5-18`.
pub fn account(sid: &str) -> Option<String> {
    let mut psid: PSID = null_mut();
    // SAFETY: valid text in, and the returned memory is freed below. The
    // buffers and their lengths match.
    unsafe {
        if ConvertStringSidToSidW(wide(sid).as_ptr(), &mut psid) == 0 {
            return None;
        }
        let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
        let (mut n, mut d, mut kind) = (256, 256, 0);
        let ok = LookupAccountSidW(
            null(),
            psid,
            name.as_mut_ptr(),
            &mut n,
            domain.as_mut_ptr(),
            &mut d,
            &mut kind,
        );
        LocalFree(psid);
        (ok != 0).then(|| format!("{}\\{}", narrow(&domain), narrow(&name)))
    }
}

/// Where a thread starts, as long as its process still runs.
#[derive(Debug, PartialEq)]
pub enum Start {
    /// The kernel path of a program or library.
    File(String),
    /// Memory that belongs to no file: code that somebody wrote there.
    Memory,
}

pub fn start_of(pid: u32, address: u64) -> Option<Start> {
    let process = Handle::process(pid, PROCESS_QUERY_INFORMATION)?;
    let address = address as *const c_void;
    let mut buf = [0u16; 1024];
    // SAFETY: Windows only looks the address up. The structure and the buffer
    // are ours, and their sizes match.
    unsafe {
        let mut memory: MEMORY_BASIC_INFORMATION = zeroed();
        let size = size_of::<MEMORY_BASIC_INFORMATION>();
        if VirtualQueryEx(process.0, address, &mut memory, size) == 0 || memory.State != MEM_COMMIT {
            return None;
        }
        if memory.Type != MEM_IMAGE {
            return Some(Start::Memory);
        }
        let n = K32GetMappedFileNameW(process.0, address, buf.as_mut_ptr(), buf.len() as u32);
        (n > 0).then(|| Start::File(narrow(&buf)))
    }
}

/// The name of a function that injected threads often start with. Windows puts
/// its own libraries at the same address in every 64-bit process.
pub fn function_at(address: u64) -> Option<&'static str> {
    const KNOWN: [(&str, &[&str]); 3] = [
        ("kernel32.dll", &["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetCommandLineW"]),
        ("kernelbase.dll", &["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"]),
        ("ntdll.dll", &["LdrLoadDll", "DbgUiRemoteBreakin"]),
    ];
    static PLACES: LazyLock<Vec<(u64, &str)>> = LazyLock::new(|| {
        let mut out = Vec::new();
        for (library, functions) in KNOWN {
            // SAFETY: valid names. These libraries are never unloaded.
            let module = unsafe { GetModuleHandleW(wide(library).as_ptr()) };
            if module.is_null() {
                continue;
            }
            for name in functions {
                let text = format!("{name}\0");
                // SAFETY: as above.
                let place = unsafe { GetProcAddress(module, text.as_ptr()) };
                out.extend(place.map(|p| (p as usize as u64, *name)));
            }
        }
        out
    });
    PLACES.iter().find(|(place, _)| *place == address).map(|(_, name)| *name)
}

/// What we learn from a file itself. That takes time, so answers are kept.
pub trait Fact: Send + 'static {
    fn learn(path: &str) -> Self;
}

/// The description a program carries about itself. It survives renaming the
/// file, which is what makes it useful.
pub type VersionInfo = Vec<(&'static str, String)>;
pub type VersionInfos = Facts<VersionInfo>;

impl Fact for VersionInfo {
    fn learn(path: &str) -> VersionInfo {
        version_info(path)
    }
}

pub const VERSION_FIELDS: [(&str, &str); 5] = [
    ("OriginalFileName", "OriginalFilename"),
    ("Description", "FileDescription"),
    ("Product", "ProductName"),
    ("Company", "CompanyName"),
    ("FileVersion", "FileVersion"),
];

/// A file's size and time.
type Stamp = (u64, u64);

pub struct Facts<T> {
    cache: HashMap<String, (Stamp, T)>,
    patience: Patience,
    /// Files we did not learn about, because reading them took too long.
    pub refused: u64,
}

impl<T> Default for Facts<T> {
    fn default() -> Self {
        Facts { cache: HashMap::new(), patience: Patience::default(), refused: 0 }
    }
}

/// What a look at a file showed.
enum Look<T> {
    Gone,
    Same,
    New(Stamp, T),
}

impl<T: Fact> Facts<T> {
    /// `near` says that the file is on a disk of this PC. `None` if the file is
    /// gone, or if learning about it took too long.
    pub fn get(&mut self, path: &str, near: bool) -> Option<&T> {
        let known = self.cache.get(path).map(|(stamp, _)| *stamp);
        let look = move |path: &str, stamp| match stamp {
            None => Look::Gone,
            stamp if stamp == known => Look::Same,
            Some(stamp) => Look::New(stamp, T::learn(path)),
        };
        let file = path.to_string();
        let found = if near {
            match stamp(path) {
                None => return None,
                stamp if stamp == known => Ok(Look::Same),
                // Any user can lock a file so that opening it has to wait.
                stamp => self.patience.ask(path, move || look(&file, stamp)),
            }
        } else {
            self.patience.ask(server(path), move || look(&file, stamp(&file)))
        };
        match found {
            Ok(Look::Gone) => return None,
            Ok(Look::Same) => {}
            Ok(Look::New(stamp, info)) => {
                if self.cache.len() > 10_000 {
                    self.cache.clear();
                }
                self.cache.insert(path.into(), (stamp, info));
            }
            Err(TooSlow) => {
                self.refused += 1;
                if near {
                    // This is another file than the one we know.
                    return None;
                }
            }
        }
        self.cache.get(path).map(|(_, fact)| fact)
    }
}

/// Never waits for whoever locked the file or its folder. The standard library
/// would list the folder if we may not open the file.
fn stamp(path: &str) -> Option<Stamp> {
    let name = if path.starts_with(r"\\") { wide(path) } else { wide(&format!(r"\\?\{path}")) };
    // SAFETY: plain data out, and the result is checked.
    let found = unsafe {
        let mut found: WIN32_FILE_ATTRIBUTE_DATA = zeroed();
        let to = (&raw mut found).cast();
        (GetFileAttributesExW(name.as_ptr(), GetFileExInfoStandard, to) != 0).then_some(found)?
    };
    let join = |high: u32, low: u32| (high as u64) << 32 | low as u64;
    let time = found.ftLastWriteTime;
    Some((join(found.nFileSizeHigh, found.nFileSizeLow), join(time.dwHighDateTime, time.dwLowDateTime)))
}

/// `\\name` for a path on a server, or the drive.
fn server(path: &str) -> &str {
    let start = if path.starts_with(r"\\") { 2 } else { 0 };
    &path[..path[start..].find('\\').map_or(path.len(), |i| i + start)]
}

/// Someone else took too long, or has before.
#[derive(Debug, PartialEq)]
struct TooSlow;

/// Limits how long others can keep us waiting. Whoever is slow uses up what
/// they are granted, and is not asked again for a while.
struct Patience {
    since: Instant,
    /// Slow answers, by who gave them.
    spent: HashMap<String, Duration>,
    /// All answers.
    waited: Duration,
    helper: Option<Helper>,
    /// Threads that wait, perhaps for ever, for an answer we gave up on.
    stuck: Vec<JoinHandle<()>>,
}

impl Default for Patience {
    fn default() -> Self {
        Patience {
            since: Instant::now(),
            spent: HashMap::new(),
            waited: Duration::ZERO,
            helper: None,
            stuck: Vec::new(),
        }
    }
}

impl Patience {
    const PERIOD: Duration = Duration::from_secs(60);
    const EACH: Duration = Duration::from_secs(1);
    const ALL: Duration = Duration::from_secs(5);
    /// Many answers that are just not slow add up, too.
    const EVEN_QUICK: Duration = Duration::from_secs(20);
    /// An answer within this time is not slow.
    const QUICK: Duration = Duration::from_millis(50);
    const MAX_STUCK: usize = 20;

    fn ask<T: Send + 'static>(
        &mut self,
        whom: &str,
        question: impl FnOnce() -> T + Send + 'static,
    ) -> std::result::Result<T, TooSlow> {
        if self.since.elapsed() > Self::PERIOD {
            self.since = Instant::now();
            self.spent.clear();
            self.waited = Duration::ZERO;
        }
        self.stuck.retain(|thread| {
            stop_waiting(thread);
            !thread.is_finished()
        });
        let each = Self::EACH.saturating_sub(self.spent.get(whom).copied().unwrap_or_default());
        let all = Self::ALL.saturating_sub(self.spent.values().sum());
        let limit = each.min(all);
        let enough = self.waited > Self::EVEN_QUICK || self.stuck.len() >= Self::MAX_STUCK;
        if limit.is_zero() || enough {
            return Err(TooSlow);
        }
        let helper = self.helper.take().unwrap_or_else(Helper::start);
        let (sender, answers) = channel();
        let start = Instant::now();
        let job = move || {
            sender.send(question()).ok();
        };
        helper.jobs.send(Box::new(job)).ok();
        let answer = answers.recv_timeout(limit);
        if answer.is_ok() || helper.give_up(&answers) {
            self.helper = Some(helper);
        } else {
            self.stuck.push(helper.thread);
        }
        let took = start.elapsed();
        self.waited += took;
        if answer.is_err() || took > Self::QUICK {
            *self.spent.entry(whom.into()).or_default() += took;
        }
        answer.map_err(|_| TooSlow)
    }
}

/// A thread that waits in our place.
struct Helper {
    jobs: Sender<Box<dyn FnOnce() + Send>>,
    thread: JoinHandle<()>,
}

impl Helper {
    fn start() -> Self {
        let (jobs, todo) = channel::<Box<dyn FnOnce() + Send>>();
        let thread = std::thread::spawn(move || todo.into_iter().for_each(|job| job()));
        Helper { jobs, thread }
    }

    /// Ends the waiting. Tells whether the thread is free again.
    fn give_up<T>(&self, answers: &Receiver<T>) -> bool {
        for _ in 0..20 {
            stop_waiting(&self.thread);
            match answers.recv_timeout(Duration::from_millis(5)) {
                // What it answers now is worth nothing.
                Ok(_) => return true,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return false,
            }
        }
        false
    }
}

/// Makes what a thread is waiting for in Windows fail.
fn stop_waiting(thread: &JoinHandle<()>) {
    // SAFETY: the handle is valid for as long as `thread` is.
    unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
}

fn version_info(path: &str) -> VersionInfo {
    let path = wide(path);
    let mut out = Vec::new();
    // SAFETY: the buffer is as large as Windows asks for, and the pointers it
    // returns point into that buffer, which outlives their use.
    unsafe {
        // From the program itself. Its language file says `Cmd.Exe.MUI`, and
        // describes it in the language of this PC.
        let size = GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, path.as_ptr(), null_mut());
        if size == 0 {
            return out;
        }
        let mut block = vec![0u8; size as usize];
        let to = block.as_mut_ptr().cast();
        if GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL, path.as_ptr(), 0, size, to) == 0 {
            return out;
        }
        let query = |what: &str| {
            let mut data: *mut c_void = null_mut();
            let mut n = 0u32;
            let ok = VerQueryValueW(block.as_ptr().cast(), wide(what).as_ptr(), &mut data, &mut n);
            (ok != 0 && n > 0 && !data.is_null()).then_some((data as *const u16, n as usize))
        };
        let mut languages = Vec::new();
        if let Some((data, bytes)) = query(r"\VarFileInfo\Translation") {
            for i in 0..bytes / 4 {
                languages.push((*data.add(i * 2), *data.add(i * 2 + 1)));
            }
        }
        // Common values, for files whose language list is missing or wrong.
        languages.extend([(0x409, 0x4b0), (0x409, 0x4e4), (0, 0x4b0)]);
        for (field, name) in VERSION_FIELDS {
            let text = languages.iter().find_map(|(language, page)| {
                let (data, n) = query(&format!(r"\StringFileInfo\{language:04x}{page:04x}\{name}"))?;
                let text = narrow(std::slice::from_raw_parts(data, n));
                (!text.trim().is_empty()).then(|| text.trim().to_string())
            });
            out.extend(text.map(|t| (field, t)));
        }
    }
    out
}

/// A number from the registry.
pub fn dword(root: HKEY, key: &str, name: &str) -> Option<u32> {
    let (mut value, mut size) = (0u32, 4u32);
    // SAFETY: the texts are null-terminated and the size matches the value.
    let code = unsafe {
        RegGetValueW(
            root,
            wide(key).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&raw mut value).cast(),
            &mut size,
        )
    };
    (code == 0).then_some(value)
}

/// A registry value as Sysmon would show it, or `None` if it cannot be read.
/// `key` is a kernel path such as `\REGISTRY\MACHINE\SOFTWARE`.
pub fn registry_value(key: &str, name: &str) -> Option<String> {
    let hive = |prefix: &str| {
        let head = key.get(..prefix.len())?;
        head.eq_ignore_ascii_case(prefix).then(|| &key[prefix.len()..])
    };
    let (root, path) = hive(r"\REGISTRY\MACHINE\")
        .map(|p| (HKEY_LOCAL_MACHINE, p))
        .or_else(|| hive(r"\REGISTRY\USER\").map(|p| (HKEY_USERS, p)))?;
    let mut data = vec![0u8; MAX_VALUE_BYTES];
    let (mut kind, mut n) = (0, data.len() as u32);
    // SAFETY: the buffer and its length match, and the key is closed.
    let code = unsafe {
        let mut opened: HKEY = null_mut();
        let access = KEY_QUERY_VALUE | KEY_WOW64_64KEY;
        if RegOpenKeyExW(root, wide(path).as_ptr(), 0, access, &mut opened) != 0 {
            return None;
        }
        let code = RegQueryValueExW(
            opened,
            wide(name).as_ptr(),
            null(),
            &mut kind,
            data.as_mut_ptr(),
            &mut n,
        );
        RegCloseKey(opened);
        code
    };
    data.truncate(n as usize);
    (code == 0).then(|| value_text(kind, &data))
}

fn value_text(kind: u32, data: &[u8]) -> String {
    match (kind, data.len()) {
        (REG_DWORD, 4) => {
            format!("DWORD (0x{:08x})", u32::from_le_bytes(data.try_into().unwrap()))
        }
        (REG_QWORD, 8) => {
            let n = u64::from_le_bytes(data.try_into().unwrap());
            format!("QWORD (0x{:08x}-0x{:08x})", n >> 32, n as u32)
        }
        (REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ, _) => {
            let text = super::etw::utf16(data);
            let mut parts = text.split('\0').filter(|p| !p.is_empty());
            let text = if kind == REG_MULTI_SZ {
                parts.collect::<Vec<_>>().join(" ")
            } else {
                parts.next().unwrap_or("").to_string()
            };
            if text.is_empty() { "(Empty)".into() } else { text }
        }
        _ => "Binary Data".into(),
    }
}

/// Lets an administrator look at processes of other accounts.
pub fn enable_debug_privilege() -> io::Result<()> {
    // SAFETY: plain data in, all results checked, the token is closed on drop.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle(token);
        let mut wanted: TOKEN_PRIVILEGES = zeroed();
        wanted.PrivilegeCount = 1;
        wanted.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        let name = wide("SeDebugPrivilege");
        if LookupPrivilegeValueW(null(), name.as_ptr(), &mut wanted.Privileges[0].Luid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let ok = AdjustTokenPrivileges(token.0, 0, &wanted, 0, null_mut(), null_mut());
        // Success is also reported when nothing was granted.
        if ok == 0 || GetLastError() != ERROR_SUCCESS {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
#[repr(C)]
#[derive(Clone, Copy)]
struct HandleEntry {
    object: usize,
    pid: usize,
    handle: usize,
    access: u32,
    trace_index: u16,
    kind: u16,
    attributes: u32,
    reserved: u32,
}

/// Registry keys that programs hold open right now: kernel object address and
/// path. Events name a key only when it is opened, so without this we could
/// not name keys that were opened before we started.
///
/// Processes that Windows protects cannot be inspected and are left out.
pub fn open_keys() -> Vec<(u64, String)> {
    const EXTENDED_HANDLES: i32 = 64;
    const TOO_SMALL: i32 = 0xC000_0004_u32 as i32; // STATUS_INFO_LENGTH_MISMATCH

    // A key of our own shows which type number stands for registry keys.
    let mut own: HKEY = null_mut();
    // SAFETY: plain call; the result is checked.
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide("SOFTWARE").as_ptr(), 0, KEY_READ, &mut own) } != 0 {
        return Vec::new();
    }
    let mut buffer = vec![0u64; 1 << 20];
    loop {
        let size = (buffer.len() * 8) as u32;
        let mut needed = 0;
        // SAFETY: the buffer and its length match.
        let code = unsafe {
            NtQuerySystemInformation(EXTENDED_HANDLES, buffer.as_mut_ptr().cast(), size, &mut needed)
        };
        match code {
            0 => break,
            TOO_SMALL if buffer.len() < 1 << 26 => {
                let more = (needed as usize / 8).max(buffer.len()) * 5 / 4;
                buffer = vec![0; more];
            }
            _ => {
                // SAFETY: we own the key.
                unsafe { RegCloseKey(own) };
                return Vec::new();
            }
        }
    }
    let room = (buffer.len() * 8 - 16) / size_of::<HandleEntry>();
    // SAFETY: Windows filled the buffer with a count, a reserved word and then
    // that many entries; the count is limited to what the buffer can hold.
    let entries = unsafe {
        let first = buffer.as_ptr().add(2) as *const HandleEntry;
        std::slice::from_raw_parts(first, (buffer[0] as usize).min(room))
    };
    let us = std::process::id() as usize;
    let key_kind = entries.iter().find(|e| e.pid == us && e.handle == own as usize).map(|e| e.kind);
    // SAFETY: we own the key.
    unsafe { RegCloseKey(own) };

    let mut out = Vec::new();
    let mut current: (usize, Option<Handle>) = (0, None);
    for e in entries.iter().filter(|e| Some(e.kind) == key_kind && e.object != 0) {
        if e.pid == us {
            continue;
        }
        if current.0 != e.pid {
            current = (e.pid, open_for_handles(e.pid as u32));
        }
        if let Some(name) = current.1.as_ref().and_then(|p| key_name(p, e.handle)) {
            out.push((e.object as u64, name));
        }
    }
    out
}

fn open_for_handles(pid: u32) -> Option<Handle> {
    // Leave the process that holds everyone's passwords alone. Touching it is
    // what attackers do, and its keys are not worth it.
    if process_image(pid)?.to_lowercase().ends_with(r"\lsass.exe") {
        return None;
    }
    Handle::process(pid, PROCESS_DUP_HANDLE)
}

fn key_name(process: &Handle, handle: usize) -> Option<String> {
    const OBJECT_NAME: i32 = 1;
    let mut copy = null_mut();
    let mut buf = [0u64; 512];
    // SAFETY: the copied handle is ours and closed on drop. Windows writes a
    // UNICODE_STRING whose text lies within the buffer we gave it.
    unsafe {
        let ok = DuplicateHandle(process.0, handle as HANDLE, GetCurrentProcess(), &mut copy, 0, 0, DUPLICATE_SAME_ACCESS);
        if ok == 0 {
            return None;
        }
        let copy = Handle(copy);
        let size = (buf.len() * 8) as u32;
        if NtQueryObject(copy.0, OBJECT_NAME, buf.as_mut_ptr().cast(), size, null_mut()) != 0 {
            return None;
        }
        let name = &*(buf.as_ptr() as *const UNICODE_STRING);
        if name.Buffer.is_null() {
            return None;
        }
        let text = std::slice::from_raw_parts(name.Buffer, name.Length as usize / 2);
        Some(String::from_utf16_lossy(text))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::System::Ioctl::*;
    use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};

    #[test]
    fn knows_a_windows_program() {
        let path = r"C:\Windows\System32\cmd.exe";
        let mut infos = VersionInfos::default();
        let info = infos.get(path, true).unwrap();
        let field = |f: &str| info.iter().find(|(n, _)| *n == f).map(|(_, v)| v.as_str());
        assert_eq!(field("OriginalFileName"), Some("Cmd.Exe"));
        assert_eq!(field("Company"), Some("Microsoft Corporation"));
        assert!(infos.get(r"C:\no\such\file.exe", true).is_none());

        // The same file over a slower way, and once no time is left for that.
        let slow = VersionInfos::default().get(path, false).cloned();
        assert_eq!(slow.as_ref(), infos.get(path, true));
        infos.patience.spent.insert("C:".into(), Patience::EACH);
        assert_eq!(slow.as_ref(), infos.get(path, false), "what we know is still told");
        assert!(infos.get(r"C:\Windows\System32\where.exe", false).is_none());
        assert_eq!(infos.refused, 2);
    }

    #[test]
    fn a_thread_start_is_found_in_its_library_or_in_none() {
        let us = std::process::id();
        // SAFETY: a valid name of a library that is always loaded.
        let kernel32 = unsafe { GetModuleHandleW(wide("kernel32.dll").as_ptr()) };
        // SAFETY: as above.
        let load = unsafe { GetProcAddress(kernel32, c"LoadLibraryW".as_ptr().cast()) }.unwrap() as usize as u64;
        let Some(Start::File(path)) = start_of(us, load) else { panic!("not found") };
        assert!(path.to_lowercase().ends_with(r"\windows\system32\kernel32.dll"), "{path}");
        assert_eq!((function_at(load), function_at(load + 1)), (Some("LoadLibraryW"), None));
        let ours = vec![0u8; 100_000];
        assert_eq!(start_of(us, ours.as_ptr() as u64), Some(Start::Memory));
        assert_eq!(start_of(us, 0x10), None);
    }

    #[test]
    fn nobody_can_keep_us_waiting() {
        assert_eq!((server(r"\\pc\share\x.exe"), server(r"G:\x.exe"), server(r"\\pc")), (r"\\pc", "G:", r"\\pc"));
        let mut patience = Patience::default();
        let slow = |time| move || std::thread::sleep(Duration::from_millis(time));
        let start = Instant::now();
        assert_eq!(patience.ask("quick", || 7), Ok(7));

        // Slow answers count as well as missing ones.
        assert_eq!(patience.ask("a", slow(600)), Ok(()));
        assert!(patience.spent["a"] >= Duration::from_millis(600));
        assert_eq!(patience.ask("a", slow(30_000)), Err(TooSlow));
        assert!(start.elapsed() < Duration::from_secs(15));
        assert_eq!(patience.stuck.len(), 1, "sleeping cannot be stopped");
        assert_eq!(patience.ask("a", || ()), Err(TooSlow), "now it is not even asked");
        assert!(patience.waited >= Duration::from_secs(1));
        assert_eq!(patience.ask("b", || 8), Ok(8), "others are still asked");

        // Later, everyone gets another chance.
        patience.since = Instant::now().checked_sub(Patience::PERIOD * 2).unwrap();
        assert_eq!(patience.ask("a", || 9), Ok(9));
        patience.spent.insert("c".into(), Patience::ALL);
        assert_eq!(patience.ask("b", || 10), Err(TooSlow), "nor all of them together");
        patience.spent.clear();
        patience.waited = Patience::EVEN_QUICK * 2;
        assert_eq!(patience.ask("b", || 10), Err(TooSlow), "nor with many answers just quick enough");
        patience.since = Instant::now().checked_sub(Patience::PERIOD * 2).unwrap();
        assert_eq!(patience.ask("b", || 10), Ok(10));

        // Threads that never come back are not joined by ever more of them.
        let mut patience = Patience::default();
        let (keep, wait) = channel::<()>();
        let wait = std::sync::Arc::new(std::sync::Mutex::new(wait));
        for _ in 0..Patience::MAX_STUCK {
            let wait = std::sync::Arc::clone(&wait);
            patience.stuck.push(std::thread::spawn(move || {
                wait.lock().unwrap().recv().ok();
            }));
        }
        assert_eq!(patience.ask("d", || 11), Err(TooSlow));
        drop(keep);
        while !patience.stuck.iter().all(|thread| thread.is_finished()) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(patience.ask("d", || 11), Ok(11), "until they do");
        assert!(patience.stuck.is_empty());
    }

    /// Has Windows ask us before anyone else opens this file or folder, and
    /// does not answer until the lock is dropped. Any program may do that.
    struct Lock {
        _file: std::fs::File,
        _request: Box<(OVERLAPPED, REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_OUTPUT_BUFFER)>,
    }

    fn lock(path: &std::path::Path) -> Lock {
        let folder = path.is_dir();
        let file = std::fs::File::options()
            .read(true)
            .share_mode(if folder { 0 } else { 7 })
            .custom_flags(FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap();
        // SAFETY: the structures outlive the request, which ends with the file,
        // and their sizes match.
        let code = unsafe {
            let mut request: Box<(OVERLAPPED, REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_OUTPUT_BUFFER)> =
                Box::new(zeroed());
            let (overlapped, input, output) = &mut *request;
            input.StructureVersion = 1;
            input.StructureLength = size_of_val(input) as u16;
            input.RequestedOplockLevel = OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE;
            input.Flags = REQUEST_OPLOCK_INPUT_FLAG_REQUEST;
            let (code, sizes) = if folder {
                (FSCTL_REQUEST_OPLOCK, (size_of_val(input), size_of_val(output)))
            } else {
                (FSCTL_REQUEST_BATCH_OPLOCK, (0, 0))
            };
            let (from, to) = ((&raw const *input).cast(), (&raw mut *output).cast());
            DeviceIoControl(
                file.as_raw_handle(),
                code,
                from,
                sizes.0 as u32,
                to,
                sizes.1 as u32,
                null_mut(),
                overlapped,
            );
            assert_eq!(GetLastError(), ERROR_IO_PENDING, "the lock is granted");
            request
        };
        Lock { _file: file, _request: code }
    }

    #[test]
    fn locks_do_not_stop_us() {
        let base = std::env::temp_dir().join(format!("edr-lock-test-{}", std::process::id()));
        let program = base.join("program.exe");
        std::fs::create_dir_all(base.join("Folder in between")).unwrap();
        std::fs::copy(r"C:\Windows\System32\cmd.exe", &program).unwrap();

        let mut infos = VersionInfos::default();
        let (start, held) = (Instant::now(), lock(&program));
        assert!(infos.get(program.to_str().unwrap(), true).is_none());
        let took = start.elapsed();
        assert!(took > Duration::from_millis(900) && took < Duration::from_secs(15), "{took:?}");
        assert_eq!((infos.refused, infos.patience.stuck.len()), (1, 0), "nothing keeps waiting");
        assert!(infos.get(r"C:\Windows\System32\cmd.exe", true).is_some(), "others are read at once");
        drop(held);

        let mut folders = Folders::default();
        let name = base.join("Folder in between");
        let name = name.to_str().unwrap();
        assert_eq!(folders.long_name(name).as_deref(), Some("Folder in between"));
        let (start, held) = (Instant::now(), lock(&base));
        assert_eq!(folders.long_name(name), None);
        assert_eq!(folders.long_name(name), None);
        let took = start.elapsed();
        assert!(took > Duration::from_millis(900) && took < Duration::from_secs(15), "{took:?}");
        assert_eq!((folders.refused, folders.patience.stuck.len()), (2, 0));
        assert_eq!(folders.long_name(r"C:\Windows").as_deref(), Some("Windows"));

        // Nor does a program that we may not open.
        let rights = |args: &[&str]| {
            assert!(Command::new("icacls").arg(&program).args(args).output().unwrap().status.success());
        };
        drop(held);
        rights(&["/inheritance:r", "/grant:r", "*S-1-5-18:F"]);
        let (start, held) = (Instant::now(), lock(&base));
        let mut infos = VersionInfos::default();
        assert!(infos.get(program.to_str().unwrap(), true).is_none_or(|info| info.is_empty()));
        let took = start.elapsed();
        drop(held);
        rights(&["/reset"]);
        assert!(took < Duration::from_secs(10), "{took:?}");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_replaced_program_is_not_taken_for_the_old_one() {
        let path = std::env::temp_dir().join(format!("edr-replace-test-{}.exe", std::process::id()));
        let name = path.to_str().unwrap();
        let mut infos = VersionInfos::default();
        std::fs::copy(r"C:\Windows\System32\where.exe", &path).unwrap();
        assert!(infos.get(name, true).is_some());
        std::fs::copy(r"C:\Windows\System32\cmd.exe", &path).unwrap();
        infos.patience.spent.insert(name.into(), Patience::EACH);
        assert!(infos.get(name, true).is_none());
        infos.patience.spent.clear();
        let field = |(name, value): &(&str, String)| *name == "OriginalFileName" && value.to_lowercase().starts_with("cmd");
        assert!(infos.get(name, true).unwrap().iter().any(field));
        assert!(infos.get(name, false).unwrap().iter().any(field));
        std::fs::remove_file(&path).unwrap();
        assert!(infos.get(name, true).is_none() && infos.get(name, false).is_none(), "gone");
    }

    #[test]
    fn resolves_accounts_processes_and_drives() {
        assert!(account("S-1-5-18").unwrap().ends_with(r"\SYSTEM"));
        assert_eq!(account("nonsense"), None);
        let me = process_image(std::process::id()).unwrap();
        assert!(me.eq_ignore_ascii_case(&std::env::current_exe().unwrap().to_string_lossy()));
        assert!(drives().iter().any(|(d, l)| l == "C:" && d.starts_with(r"\Device\")));
    }

    #[test]
    fn reads_values_the_way_sysmon_shows_them() {
        let key = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        assert!(registry_value(key, "ProductName").unwrap().starts_with("Windows"));
        assert!(registry_value(key, "InstallDate").unwrap().starts_with("DWORD (0x"));
        assert_eq!(registry_value(key, "no such value"), None);
        assert_eq!(registry_value(r"\REGISTRY\A\{x}", "y"), None);

        let short = &key[r"\REGISTRY\MACHINE\".len()..];
        assert!(dword(HKEY_LOCAL_MACHINE, short, "InstallDate").unwrap() > 0);
        assert_eq!(dword(HKEY_LOCAL_MACHINE, short, "ProductName"), None, "not a number");

        assert_eq!(value_text(REG_DWORD, &[1, 0, 0, 0]), "DWORD (0x00000001)");
        assert_eq!(value_text(REG_QWORD, &[2, 0, 0, 0, 1, 0, 0, 0]), "QWORD (0x00000001-0x00000002)");
        assert_eq!(value_text(REG_SZ, &[0, 0]), "(Empty)");
        assert_eq!(value_text(REG_MULTI_SZ, &[97, 0, 0, 0, 98, 0, 0, 0, 0, 0]), "a b");
        assert_eq!(value_text(REG_BINARY, &[1]), "Binary Data");
        // Data whose length contradicts its type.
        assert_eq!(value_text(REG_DWORD, &[1]), "Binary Data");
    }

    #[test]
    fn names_a_key_held_by_another_process() {
        // Without administrator rights Windows hides object addresses, so this
        // only checks that the lookup runs and names what it does return.
        for (_, name) in open_keys() {
            assert!(name.to_uppercase().starts_with(r"\REGISTRY"), "{name}");
        }
    }
}
