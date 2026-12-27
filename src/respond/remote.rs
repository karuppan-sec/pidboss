//! Carries out one line that someone typed in the portal.
//!
//! What only looks is built in, or one of Windows' own tools with fixed
//! arguments and no shell in between. `run` takes any PowerShell and runs it
//! with full rights, so it stays off until the machine's administrator allows
//! it there, with `edr remote allow`. The portal cannot switch it on.

use super::{home, quarantine, stop};
use crate::orders::{Command, HELP};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::mem::zeroed;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::ptr::null;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP};
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

const LIMIT: Duration = Duration::from_secs(60);
/// The answer has to fit into what the server accepts, also once packed.
const MAX_PACKED: usize = 48 * 1024;
const MAX_READ: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 2_000;

fn permission() -> PathBuf {
    home().join("remote-run")
}

pub fn run_allowed() -> bool {
    permission().exists()
}

/// Only for the command line on the machine itself.
pub fn allow_run(allow: bool) -> Result<()> {
    let result = if allow { fs::write(permission(), "") } else { fs::remove_file(permission()) };
    match result {
        Err(e) if !allow && e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other.context("this needs a terminal that runs as administrator, on a machine that joined a server"),
    }
}

pub fn carry_out(line: &str) -> Result<Value> {
    let command = Command::parse(line)?;
    let begun = Instant::now();
    let (output, note) = answer(&command)?;
    let (output, cut) = fit(output);
    let mut text = note.unwrap_or_else(|| "Done.".into());
    if cut {
        text.push_str(" The answer was too long, so only its beginning is here.");
    }
    Ok(json!({ "ok": true, "text": text, "output": output, "ms": begun.elapsed().as_millis() as u64 }))
}

/// What to show, and anything worth saying about it.
fn answer(command: &Command) -> Result<(String, Option<String>)> {
    let tool = |name: &str, args: &[&str]| run(&system(name), args, false);
    let plain = |text: String| Ok((text, None));
    match command {
        Command::Help => plain(HELP.into()),
        Command::Processes(words) => plain(only(&processes(), words, 1)),
        Command::Folder(path) => plain(folder(path)?),
        Command::Show(path) => plain(show(path)?),
        Command::Hash(path) => {
            let i = quarantine::fingerprint(path)?;
            plain(format!("SHA-256  {}\nSize     {}\nCreated  {}\nChanged  {}", i.sha256, i.size, date(i.created), date(i.modified)))
        }
        Command::Connections(words) => {
            let (text, note) = tool("netstat.exe", &["-ano"])?;
            Ok((only(&text, words, 4), note))
        }
        Command::Services(words) => {
            let (text, note) = tool("sc.exe", &["query", "type=", "service", "state=", "all", "bufsize=", "262144"])?;
            Ok((only(&services(&text), words, 0), note))
        }
        Command::Tasks(words) => {
            let (text, note) = tool("schtasks.exe", &["/query", "/fo", "csv", "/nh"])?;
            Ok((only(&text, words, 0), note))
        }
        Command::Registry(key) => tool("reg.exe", &["query", key]),
        Command::Names(words) => {
            let (text, note) = tool("ipconfig.exe", &["/displaydns"])?;
            Ok((names(&text, words), note))
        }
        Command::Addresses => tool("ipconfig.exe", &["/all"]),
        Command::Run(script) => {
            ensure!(
                run_allowed(),
                "\"run\" is not allowed on this machine. Its administrator can allow it there with: edr remote allow"
            );
            let shell = system(r"WindowsPowerShell\v1.0\powershell.exe");
            let script = format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8; {script}");
            run(&shell, &["-NoProfile", "-NonInteractive", "-Command", &script], true)
        }
    }
}

fn system(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join(name)
}

/// The first lines, which are headings, and those with this text.
fn only(text: &str, words: &str, headings: usize) -> String {
    let words = words.to_lowercase();
    let lines = text.lines().enumerate().filter(|(i, l)| *i < headings || l.to_lowercase().contains(&words));
    lines.map(|(_, l)| l).collect::<Vec<_>>().join("\n")
}

fn date(ms: u64) -> String {
    let time = i64::try_from(ms).ok().and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok());
    time.map_or_else(String::new, |t| t.to_zoned(jiff::tz::TimeZone::system()).strftime("%Y-%m-%d %H:%M:%S").to_string())
}

fn processes() -> String {
    let mut out = format!("{:>7} {:>7}  {:19}  Program\n", "ID", "Parent", "Started");
    for (pid, parent) in stop::running() {
        let (image, started) = stop::about(pid).unwrap_or_default();
        let image = if image.is_empty() { "(Windows does not say)".into() } else { image };
        out.push_str(&format!("{pid:>7} {parent:>7}  {:19}  {image}\n", date(started)));
    }
    out
}

fn folder(path: &str) -> Result<String> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(path).with_context(|| format!("opening {path}"))?.take(MAX_ENTRIES) {
        let entry = entry?;
        // About the entry itself, not where it may lead.
        let Ok(about) = entry.metadata() else { continue };
        let changed = about.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
        let changed = date(changed.map_or(0, |d| d.as_millis() as u64));
        let hidden = if about.file_attributes() & 2 != 0 { "  (hidden)" } else { "" };
        let kind = if about.is_symlink() { "link".into() } else if about.is_dir() { "folder".into() } else { about.len().to_string() };
        entries.push((!about.is_dir(), entry.file_name().to_string_lossy().to_lowercase(), format!("{changed}  {kind:>14}  {}{hidden}", entry.file_name().display())));
    }
    entries.sort();
    let full = if entries.len() == MAX_ENTRIES { format!("\nOnly {MAX_ENTRIES} entries are shown.") } else { String::new() };
    Ok(entries.into_iter().map(|(.., line)| line).collect::<Vec<_>>().join("\n") + &full)
}

fn show(path: &str) -> Result<String> {
    if quarantine::is_ours(path, &super::folder()) {
        bail!("Refused: PIDboss keeps its own secrets there.");
    }
    let mut data = Vec::new();
    fs::File::open(path).with_context(|| format!("opening {path}"))?.take(MAX_PACKED as u64 * 2).read_to_end(&mut data)?;
    if let Some(rest) = data.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return Ok(String::from_utf16_lossy(&units));
    }
    if data.contains(&0) {
        bail!("That is not a text file. \"hash\" works for any file.");
    }
    Ok(String::from_utf8(data).unwrap_or_else(|e| from_console(e.as_bytes())))
}

/// One line for each service instead of nine.
fn services(text: &str) -> String {
    let (mut out, mut name, mut title) = (Vec::new(), "", "");
    // The words before the colons differ between languages, their order does not.
    for block in text.split("\r\n\r\n").flat_map(|b| b.split("\n\n")) {
        let mut parts = block.lines().filter_map(|l| l.split_once(':')).map(|(_, v)| v.trim());
        (name, title) = (parts.next().unwrap_or(name), parts.next().unwrap_or(title));
        let state = parts.nth(1).unwrap_or("");
        if !state.is_empty() {
            out.push(format!("{:10}  {name}  ({title})", state.split_whitespace().last().unwrap_or("")));
        }
    }
    out.join("\n")
}

/// Which names were looked up. The rest of the listing depends on the language.
fn names(text: &str, words: &str) -> String {
    let words = words.to_lowercase();
    let mut lines = text.lines().map(str::trim).peekable();
    let mut found = Vec::new();
    while let Some(line) = lines.next() {
        let heading = lines.peek().is_some_and(|next| next.len() > 5 && next.bytes().all(|b| b == b'-'));
        if heading && line.to_lowercase().contains(&words) {
            found.push(line);
        }
    }
    found.sort_unstable();
    found.dedup();
    found.join("\n")
}

/// Windows' older tools write in the code page of the console.
fn from_console(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    // SAFETY: the buffers and their lengths match. Never more units than bytes.
    unsafe {
        let mut units = vec![0u16; data.len()];
        let n = MultiByteToWideChar(CP_OEMCP, 0, data.as_ptr(), data.len() as i32, units.as_mut_ptr(), units.len() as i32);
        String::from_utf16_lossy(&units[..n.max(0) as usize])
    }
}

/// Everything started inside ends when this is dropped.
struct Job(OwnedHandle);

impl Job {
    fn new() -> Result<Job> {
        // SAFETY: the result is checked and owned; the structure fits its kind.
        unsafe {
            let raw = CreateJobObjectW(null(), null());
            if raw.is_null() {
                return Err(std::io::Error::last_os_error().into());
            }
            let job = OwnedHandle::from_raw_handle(raw);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let size = size_of_val(&limits) as u32;
            if SetInformationJobObject(raw, JobObjectExtendedLimitInformation, (&raw const limits).cast(), size) == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            Ok(Job(job))
        }
    }
}

fn collect(mut from: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut kept, mut buf) = (Vec::new(), [0u8; 16 * 1024]);
        // Reads on when there is enough, so that the program does not get stuck.
        while let Ok(n @ 1..) = from.read(&mut buf) {
            let room = MAX_READ.saturating_sub(kept.len());
            kept.extend(&buf[..n.min(room)]);
        }
        send.send(kept).ok();
    });
    receive
}

fn run(program: &Path, args: &[&str], utf8: bool) -> Result<(String, Option<String>)> {
    let job = Job::new().context("preparing")?;
    let mut child = std::process::Command::new(program)
        .args(args)
        .current_dir(system(""))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .with_context(|| format!("starting {}", program.display()))?;
    // SAFETY: we own both handles.
    if unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), child.as_raw_handle()) } == 0 {
        // It may have ended already, which is fine.
        if child.try_wait()?.is_none() {
            child.kill().ok();
            bail!("Windows does not let us watch over the command.");
        }
    }
    let out = collect(child.stdout.take().context("no output")?);
    let err = collect(child.stderr.take().context("no output")?);
    let begun = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(status) => break Some(status),
            None if begun.elapsed() > LIMIT => break None,
            None => std::thread::sleep(Duration::from_millis(30)),
        }
    };
    // Also ends what it left behind, which would keep the output open.
    drop(job);
    child.wait().ok();
    let read = |from: mpsc::Receiver<Vec<u8>>| from.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
    let words = |data: Vec<u8>| if utf8 { String::from_utf8_lossy(&data).into_owned() } else { from_console(&data) };
    let mut text = words(read(out));
    let errors = words(read(err));
    if !errors.trim().is_empty() {
        text.push_str(if text.is_empty() { "" } else { "\n" });
        text.push_str(errors.trim_end());
    }
    let note = match status {
        None => Some(format!("Ended after {} seconds, with everything it had started.", LIMIT.as_secs())),
        Some(s) if !s.success() => Some(format!("It reported a problem ({}).", s.code().unwrap_or(-1))),
        _ => None,
    };
    Ok((text, note))
}

/// As much of the text as fits into an answer, and whether some was cut.
fn fit(text: String) -> (String, bool) {
    let mut packed = 0;
    for (at, c) in text.char_indices() {
        packed += match c {
            '"' | '\\' | '\n' | '\r' | '\t' => 2,
            c if c.is_control() => 6,
            c => c.len_utf8(),
        };
        if packed > MAX_PACKED {
            return (text[..at].to_string(), true);
        }
    }
    (text, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(line: &str) -> String {
        let answer = carry_out(line).unwrap();
        assert_eq!(answer["ok"], true);
        answer["output"].as_str().unwrap().to_string()
    }

    #[test]
    fn looking_around_works() {
        let me = std::process::id().to_string();
        let listed = output("ps edr");
        assert!(listed.lines().count() > 1 && listed.contains(&me), "{listed}");
        assert!(output(r"ls C:\Windows").to_lowercase().contains("system32"));
        assert!(output(r"cat C:\Windows\System32\drivers\etc\hosts").contains('#'));
        assert!(output(r"hash C:\Windows\explorer.exe").contains("SHA-256"));
        assert!(output("services EventLog").contains("EventLog"));
        assert!(output(r#"reg "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion""#).contains("ProductName"));
        assert!(output("netstat").lines().count() > 4);
        assert!(output("help").contains("netstat"));
    }

    #[test]
    fn secrets_and_mistakes_are_refused() {
        let own = home().join("agent.json");
        assert!(carry_out(&format!("cat {}", own.display())).unwrap_err().to_string().contains("secrets"));
        assert!(carry_out(r"cat C:\Windows\explorer.exe").unwrap_err().to_string().contains("not a text file"));
        assert!(carry_out(r"ls C:\there\is\no\such").is_err());
    }

    #[test]
    fn answers_fit_the_server() {
        let (text, cut) = fit("\"\\\n".repeat(20_000));
        assert!(cut && serde_json::to_string(&text).unwrap().len() <= MAX_PACKED + 16);
        assert_eq!(fit("short".into()), ("short".into(), false));
    }

    #[test]
    fn lists_are_shortened() {
        let sc = "\r\nSERVICE_NAME: a\r\nDISPLAY_NAME: The A: one\r\n        TYPE   : 10  WIN32\r\n        STATE  : 4  RUNNING \r\n    (X)\r\n        CODE : 0\r\n\r\nSERVICE_NAME: b\r\nDISPLAY_NAME: B\r\n  TYPE : 20\r\n  STATE : 1  STOPPED \r\n";
        assert_eq!(services(sc), "RUNNING     a  (The A: one)\nSTOPPED     b  (B)");
        let dns = "\n    b.example\n    ----------------\n    Name : b.example\n\n    a.example\n    ------\n";
        assert_eq!(names(dns, ""), "a.example\nb.example");
        assert_eq!(names(dns, "B.EX"), "b.example");
    }
}
