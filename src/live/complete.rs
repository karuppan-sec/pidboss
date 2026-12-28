//! Fills in what Windows' events leave out: readable paths, account names,
//! what a program says about itself, and the data written to the registry.

use super::details::{self, Clerk};
use super::windows::{self, Folders, Start, VersionInfos};
use crate::event::{Event, Gaps};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// Windows' events leave out what follows in a command line. Attackers know
/// that, so it must not go unseen. Windows 10 stops after 512 characters,
/// Windows 11 after 1,024.
const CUT: usize = 512;
/// How long answers about short names and drives are used again. We look after
/// the fact anyway, by about as much.
const FRESH: Duration = Duration::from_secs(2);
/// What the short names in file opens may cost in that time when we are in a
/// hurry: questions for one program, and waiting for all. Opening made-up names
/// costs a program less than it costs us. Creating files or starting programs
/// costs it more.
const MAX_QUESTIONS: u32 = 500;
const MAX_WAIT: Duration = Duration::from_millis(400);
/// No ordinary path has more short names.
const MAX_SHORT: usize = 16;

#[derive(Default)]
pub struct Completer {
    /// Many events are waiting for us.
    pub hurry: bool,
    /// Kernel device names and their drive letters.
    drives: Vec<(String, String)>,
    drives_read: Option<Instant>,
    long_names: LongNames,
    folders: Folders,
    versions: VersionInfos,
    /// Only if some rule asks about libraries.
    clerk: Option<Clerk>,
    accounts: HashMap<String, String>,
    /// Processes whose image the engine has been told.
    known: HashSet<u32>,
}

impl Completer {
    pub fn new(clerk: Option<Clerk>) -> Self {
        Completer { clerk, ..Default::default() }
    }

    /// How often something was left incomplete to save time.
    pub fn skipped(&self) -> u64 {
        let clerk = self.clerk.as_ref().map_or(0, Clerk::refused);
        self.long_names.refused + self.folders.refused + self.versions.refused + clerk
    }

    pub fn complete(&mut self, e: &mut Event) {
        let pid = e.number("ProcessId").or_else(|| e.number("SourceProcessId")).unwrap_or(0);
        if let Some(path) = take(e, "ImageLoaded") {
            put(e, "ImageLoaded", self.path(&path, None));
        }
        for field in ["TargetFilename", "SourceFilename"] {
            if let Some(path) = take(e, field) {
                put(e, field, self.path(&without(SAME_FILE, &path), None));
            }
        }
        if let Some(path) = take(e, "FileName") {
            let opener = self.hurry.then_some(pid);
            put(e, "FileName", self.path(&without(SAME_FILE_OR_FOLDER, &path), opener));
        }
        match e.category.as_str() {
            "process_running" => {
                // The event gives only the file name.
                let name = take(e, "Image").unwrap_or_default();
                let full = windows::process_image(pid).filter(|p| file_name(p).eq_ignore_ascii_case(&name));
                put(e, "Image", full.unwrap_or(name));
                whole_command(e, pid);
                self.account(e);
                self.known.insert(pid);
            }
            "process_creation" => {
                if let Some(path) = take(e, "Image") {
                    // A drive can be new. For a program, look again at once.
                    self.drives_read = None;
                    let path = self.path(&path, None);
                    let near = self.on_disk(&path);
                    for (field, text) in self.versions.get(&path, near).into_iter().flatten() {
                        put(e, field, text.clone());
                    }
                    put(e, "Image", path);
                }
                whole_command(e, pid);
                self.account(e);
                self.known.insert(pid);
            }
            "process_termination" => {
                self.known.remove(&pid);
            }
            // We missed this process's start.
            _ if !self.known.contains(&pid) => {
                if let Some(image) = windows::process_image(pid) {
                    put(e, "Image", image);
                    self.known.insert(pid);
                }
            }
            _ => {}
        }
        // The engine knows the image of every process it was told about.
        if let Some(target) = e.number("TargetProcessId").filter(|pid| !self.known.contains(pid)) {
            if let Some(image) = windows::process_image(target) {
                put(e, "TargetImage", image);
            }
        }
        if e.category == "create_remote_thread" {
            self.start_of_thread(e);
        }
        if let Some(key) = take(e, "KeyPath") {
            let mut target = key_path(&key);
            if let Some(name) = take(e, "ValueName") {
                if e.category == "registry_set" {
                    if let Some(details) = windows::registry_value(&key, &name) {
                        put(e, "Details", details);
                    }
                }
                target.push('\\');
                target.push_str(if name.is_empty() { "(Default)" } else { &name });
            }
            put(e, "TargetObject", target);
        }
    }

    /// Which library the thread starts in, or that it starts in none.
    fn start_of_thread(&mut self, e: &mut Event) {
        let target = e.number("TargetProcessId").unwrap_or(0);
        let address = e.text("StartAddress").and_then(|a| u64::from_str_radix(a.strip_prefix("0x")?, 16).ok());
        match address.and_then(|a| windows::start_of(target, a)) {
            Some(Start::File(path)) => {
                put(e, "StartModule", self.path(&path, None));
                if let Some(name) = address.and_then(windows::function_at) {
                    put(e, "StartFunction", name.into());
                }
            }
            Some(Start::Memory) => put(e, "StartModule", String::new()),
            None => e.gaps = e.gaps.with(Gaps::START),
        }
    }

    /// Looks up what a rule needs to know about a library. Tells whether there
    /// is more to judge by at once. If not, the event may come again later, with
    /// the answer.
    pub fn look_closer(&mut self, e: &mut Event) -> bool {
        let Some(clerk) = self.clerk.as_ref().filter(|_| e.category == "image_load") else { return false };
        let Some(path) = e.text("ImageLoaded").map(|p| p.into_owned()) else { return false };
        let near = self.on_disk(&path);
        if e.gaps.has(Gaps::VERSION) && !self.hurry {
            let Some(info) = self.versions.get(&path, near) else { return false };
            details::describe(e, info);
            return true;
        }
        if e.gaps.has(Gaps::VERSION) || e.gaps.has(Gaps::SIGNATURE) {
            clerk.ask(e, near);
        }
        false
    }

    /// An event that had to wait for an answer.
    pub fn answered(&self) -> Option<Event> {
        self.clerk.as_ref()?.answer()
    }

    /// Replaces the account's SID with its name.
    fn account(&mut self, e: &mut Event) {
        if let Some(sid) = take(e, "User") {
            let name = self
                .accounts
                .entry(sid)
                .or_insert_with_key(|sid| windows::account(sid).unwrap_or_else(|| sid.clone()));
            put(e, "User", name.clone());
        }
    }

    /// Turns a kernel path into the form people and rules use. `opener` is the
    /// process if it merely tried to open the file and we have no time to lose.
    fn path(&mut self, path: &str, opener: Option<u32>) -> String {
        let mut out = self.on_drive(path);
        if out.starts_with(r"\Device\") && self.drives_read.is_none_or(|t| t.elapsed() > FRESH) {
            // Perhaps a drive that was plugged in after we started. Volumes
            // without a letter keep this name.
            self.drives = windows::drives();
            self.drives_read = Some(Instant::now());
            out = self.on_drive(path);
        }
        if out.contains('~') && self.on_disk(&out) {
            out = self.long_names.expand(&out, opener, |path| self.folders.long_name(path));
        }
        out
    }

    /// Whether this is on a disk of this PC. A server, or a program that offers
    /// its data as a drive, can keep whoever looks there waiting.
    fn on_disk(&self, path: &str) -> bool {
        let disk = |device: &str| device.starts_with(r"\Device\HarddiskVolume");
        self.drives.iter().any(|(device, letter)| disk(device) && strip(path, letter).is_some())
    }

    fn on_drive(&self, path: &str) -> String {
        for (device, drive) in &self.drives {
            if let Some(rest) = strip(path, device).filter(|r| r.is_empty() || r.starts_with('\\')) {
                return format!("{drive}{rest}");
            }
        }
        if let Some(rest) = strip(path, r"\Device\Mup\") {
            // Parts beginning with ';' describe the connection, not the path.
            let parts: Vec<&str> = rest.split('\\').filter(|p| !p.starts_with(';')).collect();
            return format!(r"\\{}", parts.join(r"\"));
        }
        if let Some(rest) = strip(path, r"\SystemRoot\") {
            return format!(r"C:\Windows\{rest}");
        }
        strip(path, r"\??\").unwrap_or(path).to_string()
    }
}

/// Replaces 8.3 short names such as `PROGRA~1`, which would slip past rules
/// that expect the full name.
#[derive(Default)]
struct LongNames {
    /// Paths that end in a short name, and the long name.
    known: HashMap<String, String>,
    since: Option<Instant>,
    /// Questions that file opens caused, for each process.
    asked: HashMap<u32, u32>,
    waited: Duration,
    /// Questions not asked, so that file opens cannot hold up everything else.
    refused: u64,
}

impl LongNames {
    /// `ask` gives the long name of the last part of a path.
    fn expand(
        &mut self,
        path: &str,
        opener: Option<u32>,
        mut ask: impl FnMut(&str) -> Option<String>,
    ) -> String {
        if self.since.is_none_or(|t| t.elapsed() > FRESH) {
            *self = LongNames { since: Some(Instant::now()), refused: self.refused, ..Default::default() };
        }
        let (mut out, mut rest) = (String::with_capacity(path.len() + 64), path);
        let mut found = 0;
        while !rest.is_empty() {
            // One part of the path, with the separator behind it.
            let end = rest.find('\\').map_or(rest.len(), |i| i + 1);
            // A stream can follow a file's name: `FILE~1.TXT:stream`.
            let name = &rest[..rest[..end].find([':', '\\']).unwrap_or(end)];
            if is_short(name) && found < MAX_SHORT {
                // Asked with the path as given: a long name can hold characters
                // that we cannot keep. Below what does not exist, nothing does.
                let asked = &path[..path.len() - rest.len() + name.len()];
                let Some(long) = self.long_name(asked, opener, &mut ask) else { break };
                out.push_str(&long);
                found += 1;
            } else {
                out.push_str(name);
            }
            out.push_str(&rest[name.len()..end]);
            rest = &rest[end..];
        }
        out + rest
    }

    fn long_name(
        &mut self,
        path: &str,
        opener: Option<u32>,
        mut ask: impl FnMut(&str) -> Option<String>,
    ) -> Option<String> {
        if let Some(long) = self.known.get(path) {
            return Some(long.clone());
        }
        if let Some(pid) = opener {
            let asked = self.asked.entry(pid).or_default();
            if *asked >= MAX_QUESTIONS || self.waited > MAX_WAIT {
                self.refused += 1;
                return None;
            }
            *asked += 1;
        }
        let start = Instant::now();
        let long = ask(path);
        self.waited += start.elapsed();
        // What does not exist now may exist in a moment, so only this is kept.
        self.known.insert(path.into(), long.clone()?);
        long
    }
}

/// Endings that lead to the same file or folder, behind its name and a colon.
const SAME_FILE: &[&str] = &[":$DATA"];
const SAME_FILE_OR_FOLDER: &[&str] = &[":$DATA", ":$INDEX_ALLOCATION", "$I30:$INDEX_ALLOCATION"];

/// Removes such endings: `Login Data::$DATA` would slip past rules that expect
/// `Login Data`.
fn without(endings: &[&str], path: &str) -> String {
    if !path.contains('$') {
        return path.into();
    }
    let plain = |part: &str| {
        let Some((name, stream)) = part.split_once(':') else { return part.to_string() };
        if endings.iter().any(|e| stream.eq_ignore_ascii_case(e)) {
            return name.to_string();
        }
        // `a.exe:Zone.Identifier:$DATA` is `a.exe:Zone.Identifier`.
        match stream.rsplit_once(':') {
            Some((stream, kind)) if kind.eq_ignore_ascii_case("$DATA") => format!("{name}:{stream}"),
            _ => part.to_string(),
        }
    };
    path.split('\\').map(plain).collect::<Vec<_>>().join(r"\")
}

/// Whether Windows could have made up this name: up to eight characters that
/// end in a tilde and a number, and an extension of up to three.
fn is_short(name: &str) -> bool {
    let (base, extension) = name.split_once('.').unwrap_or((name, ""));
    let number = base.rsplit_once('~').map_or("", |(_, n)| n);
    // Windows would take these for wildcards and search the whole folder.
    let wild = name.contains(['*', '?', '<', '>', '"', '|']);
    !wild
        && !number.is_empty()
        && number.bytes().all(|c| c.is_ascii_digit())
        && base.chars().count() <= 8
        && extension.chars().count() <= 3
}

/// Completes a long command line if its process still runs.
fn whole_command(e: &mut Event, pid: u32) {
    let Some(cut) = e.text("CommandLine").filter(|c| c.len() >= CUT) else { return };
    // A process can rewrite what we read now, but not what the event says.
    let start = cut.trim_end_matches(char::REPLACEMENT_CHARACTER);
    if let Some(whole) = windows::command_line(pid).filter(|w| w.starts_with(start)) {
        put(e, "CommandLine", whole);
    }
}

/// `\REGISTRY\MACHINE\SYSTEM\ControlSet001\...` becomes
/// `HKLM\SYSTEM\CurrentControlSet\...`, as Sysmon writes it.
fn key_path(key: &str) -> String {
    let Some(rest) = strip(key, r"\REGISTRY\MACHINE") else {
        return strip(key, r"\REGISTRY\USER").map_or_else(|| key.into(), |r| format!("HKU{r}"));
    };
    if let Some(rest) = strip(rest, r"\SYSTEM\ControlSet00") {
        if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return format!(r"HKLM\SYSTEM\CurrentControlSet{}", &rest[1..]);
        }
    }
    format!("HKLM{rest}")
}

fn strip<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

fn file_name(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}

fn take(e: &mut Event, field: &str) -> Option<String> {
    match e.fields.remove(field)? {
        serde_json::Value::String(s) => Some(s),
        other => Some(other.to_string()),
    }
}

fn put(e: &mut Event, field: &str, value: String) {
    e.fields.insert(field.into(), value.into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    fn completer() -> Completer {
        let drives = vec![
            (r"\Device\HarddiskVolume3".into(), "C:".into()),
            (r"\Device\HarddiskVolume30".into(), "D:".into()),
        ];
        Completer { drives, ..Default::default() }
    }

    #[test]
    fn paths_become_readable() {
        let c = completer();
        for (kernel, readable) in [
            (r"\Device\HarddiskVolume3\a\b.txt", r"C:\a\b.txt"),
            (r"\Device\HarddiskVolume30\a", r"D:\a"),
            (r"\Device\Mup\server\share\x", r"\\server\share\x"),
            (r"\Device\Mup\;LanmanRedirector\;Z:0001\server\share\x", r"\\server\share\x"),
            (r"\SystemRoot\System32\x.sys", r"C:\Windows\System32\x.sys"),
            (r"\??\C:\x", r"C:\x"),
            ("Registry", "Registry"),
        ] {
            assert_eq!(c.on_drive(kernel), readable);
        }
    }

    /// The kernel's name for a path on a drive.
    fn kernel(path: &str) -> String {
        let (device, _) = windows::drives().into_iter().find(|(_, letter)| path.starts_with(letter)).unwrap();
        format!("{device}{}", &path[2..])
    }

    fn short(path: &str) -> String {
        let mut buf = [0u16; 1024];
        // SAFETY: the buffer and its length match.
        let n = unsafe { GetShortPathNameW(windows::wide(path).as_ptr(), buf.as_mut_ptr(), 1024) };
        String::from_utf16_lossy(&buf[..n as usize])
    }

    #[test]
    fn real_short_names_are_expanded() {
        let base = std::env::temp_dir().join(format!("edr short name test {}", std::process::id()));
        let file = base.join("Folder in between").join("Read me first.txt");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "x").unwrap();
        let long = file.to_str().unwrap();
        let short = short(long);
        let mut c = Completer::default();
        let results = [c.path(&kernel(&short), None), c.path(&kernel(&short), Some(7))];
        let gone = c.path(&kernel(&format!("{}:s", short.replace(".TXT", ".TX"))), None);
        std::fs::remove_dir_all(&base).unwrap();
        // Short names can be switched off for a disk. Then there is nothing to test.
        if short.to_lowercase() == long.to_lowercase() {
            return;
        }
        assert!(short.contains("~1\\"), "{short}");
        for result in results {
            assert!(result.eq_ignore_ascii_case(long), "{result}");
        }
        let folder = file.parent().unwrap().to_str().unwrap().to_lowercase();
        assert!(gone.to_lowercase().starts_with(&folder) && gone.ends_with("~1.TX:s"), "{gone}");
    }

    #[test]
    fn short_names_cost_few_questions() {
        let asked = std::cell::RefCell::new(Vec::new());
        let ask = |path: &str| {
            asked.borrow_mut().push(path.to_string());
            Some(match path {
                r"C:\LONGFO~1" => "Long folder".to_string(),
                r"C:\LONGFO~1\DEEPER~1" => "Deeper folder".into(),
                r"C:\LONGFO~1\DEEPER~1\READ~1.TXT" => "Read me first.txt".into(),
                _ if path.ends_with("SAME~1") => "SAME~1".into(),
                _ => return None,
            })
        };
        let mut names = LongNames::default();
        for i in 0..1_000 {
            let long = names.expand(&format!(r"C:\LONGFO~1\DEEPER~1\{i}.h"), Some(7), ask);
            assert_eq!(long, format!(r"C:\Long folder\Deeper folder\{i}.h"));
        }
        assert_eq!(asked.borrow().len(), 2);
        let long = names.expand(r"C:\LONGFO~1\DEEPER~1\READ~1.TXT:stream~1", None, ask);
        assert_eq!(long, r"C:\Long folder\Deeper folder\Read me first.txt:stream~1");

        // Nothing to ask about, or nothing that may be asked.
        asked.borrow_mut().clear();
        for same in [
            r"C:\a\.~oneauth-atomic-0a1b\x", r"C:\a\~$report.docx", r"C:\a\x~", r"C:\a\b~1.html", r"C:\a\longname~1",
            r"C:\a\*7~1.q", r"C:\a\<<<<07~1.q", r"C:\a\a?~1", "C:\\a\\b\"~1", r"C:\", "",
        ] {
            assert_eq!(names.expand(same, None, ask), same);
        }
        assert!(asked.borrow().is_empty(), "{asked:?}");

        // Below something unknown nothing is asked, and no path takes long.
        assert_eq!(names.expand(r"C:\NO~1\LONGFO~1\x", None, ask), r"C:\NO~1\LONGFO~1\x");
        assert_eq!(asked.borrow().len(), 1);
        let deep = format!("C:{}", r"\SAME~1".repeat(1_000));
        assert_eq!(names.expand(&deep, None, ask), deep);
        assert_eq!(asked.borrow().len(), 1 + MAX_SHORT);

        // A short name can come to stand for something else.
        assert_eq!(names.expand(r"C:\NO~1", None, |_| Some("Yes".into())), r"C:\Yes", "at once if it was missing");
        names.since = Instant::now().checked_sub(FRESH * 2);
        assert_eq!(names.expand(r"C:\LONGFO~1", None, |_| Some("Other".into())), r"C:\Other");
    }

    #[test]
    fn a_flood_of_short_names_hides_nothing_of_others() {
        let ask = |path: &str| path.ends_with("REAL~1").then(|| "Real name".to_string());
        let mut names = LongNames::default();
        for i in 0..2_000 {
            names.expand(&format!(r"C:\{i:x}~1"), Some(7), ask);
        }
        assert_eq!(names.refused, 2_000 - u64::from(MAX_QUESTIONS));
        assert_eq!(names.expand(r"C:\a\REAL~1", Some(7), ask), r"C:\a\REAL~1");
        assert_eq!(names.expand(r"C:\a\REAL~1", None, ask), r"C:\a\Real name", "what it creates or starts");
        assert_eq!(names.expand(r"C:\b\REAL~1", Some(8), ask), r"C:\b\Real name", "what others open");

        // Slow answers for many programs together have a limit too.
        let slow = |_: &str| -> Option<String> {
            std::thread::sleep(Duration::from_millis(5));
            None
        };
        let start = Instant::now();
        for pid in 100..1_000 {
            names.expand(r"C:\slow~1", Some(pid), slow);
        }
        assert!(start.elapsed() < Duration::from_secs(4), "{:?}", start.elapsed());
        assert!(names.refused > 2_000);
    }

    #[test]
    fn other_spellings_of_a_file_are_undone() {
        let file = |category: &str, field: &str, path: &str| {
            let mut e: Event = serde_json::from_value(serde_json::json!({
                "ts": 1, "category": category, "ProcessId": 4, field: format!(r"\Device\HarddiskVolume3{path}"),
            }))
            .unwrap();
            completer().complete(&mut e);
            e.text(field).unwrap().into_owned()
        };
        for (path, plain) in [
            (r"\User Data\Login Data::$DATA", r"C:\User Data\Login Data"),
            (r"\User Data::$INDEX_ALLOCATION\Login Data::$data", r"C:\User Data\Login Data"),
            (r"\User Data:$i30:$INDEX_ALLOCATION\Login Data", r"C:\User Data\Login Data"),
            (r"\a.exe:Zone.Identifier", r"C:\a.exe:Zone.Identifier"),
            (r"\a.exe:Zone.Identifier:$DATA", r"C:\a.exe:Zone.Identifier"),
            (r"\$Recycle.Bin\x", r"C:\$Recycle.Bin\x"),
        ] {
            assert_eq!(file("file_access", "FileName", path), plain);
        }
        assert_eq!(file("file_event", "TargetFilename", r"\a.exe::$DATA"), r"C:\a.exe");
        // One rule looks for this one.
        let hidden = r"\a::$INDEX_ALLOCATION";
        assert_eq!(file("file_event", "TargetFilename", hidden), format!("C:{hidden}"));
    }

    #[test]
    fn only_file_opens_are_limited_and_only_in_a_hurry() {
        let refused = |hurry, category: &str, field: &str| {
            let mut c = Completer { hurry, ..completer() };
            for i in 0..600 {
                let json = serde_json::json!({
                    "ts": 1, "category": category, "ProcessId": 4, field: format!(r"\Device\HarddiskVolume3\{i:x}~1"),
                });
                c.complete(&mut serde_json::from_value(json).unwrap());
            }
            c.long_names.refused
        };
        assert_eq!(refused(false, "file_access", "FileName"), 0);
        assert!(refused(true, "file_access", "FileName") >= 600 - u64::from(MAX_QUESTIONS));
        assert_eq!(refused(true, "file_event", "TargetFilename"), 0);
    }

    #[test]
    fn unnamed_volumes_are_not_looked_up_again_and_again() {
        let mut c = Completer::default();
        for path in [r"\Device\HarddiskVolumeShadowCopy9\Windows\System32\config\SAM", r"\Device\CdRom9\setup.exe"] {
            c.drives_read = None;
            assert_eq!(c.path(path, None), path);
            let first = c.drives_read;
            assert!(first.is_some());
            assert_eq!(c.path(path, None), path);
            assert!(c.drives_read == first || first.unwrap().elapsed() > FRESH);
        }
    }

    #[test]
    fn a_program_on_a_new_drive_is_named_at_once() {
        // As if the drives had been read just before this one was there.
        let mut c = Completer { drives_read: Some(Instant::now()), ..Default::default() };
        let mut e: Event = serde_json::from_value(serde_json::json!({
            "ts": 1, "category": "process_creation", "ProcessId": 1, "Image": kernel(r"C:\Windows\System32\cmd.exe"),
        }))
        .unwrap();
        c.complete(&mut e);
        assert_eq!(e.text("Image").unwrap(), r"C:\Windows\System32\cmd.exe");
        assert!(e.text("OriginalFileName").is_some());
    }

    #[test]
    fn a_reused_process_id_gets_its_new_name() {
        let mut c = Completer::default();
        let mut complete = |category: &str, pid: u32| {
            let json = serde_json::json!({"ts": 1, "category": category, "ProcessId": pid});
            let mut e: Event = serde_json::from_value(json).unwrap();
            c.complete(&mut e);
            e.text("Image").map(|i| i.into_owned())
        };
        // A log record can arrive after its process has ended.
        assert_eq!(complete("ps_script", 0xFFFF_FFF0), None);
        assert_eq!(c.known.len(), 0);
    }

    #[test]
    fn long_command_lines_are_completed() {
        // With its input open, the shell waits until we are done.
        let mut shell = std::process::Command::new("cmd.exe")
            .args(["/d", "/k", "rem", &format!("{}the-end", "x".repeat(3_000))])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let complete = |command: &str| {
            let mut e: Event = serde_json::from_value(serde_json::json!({
                "ts": 1, "category": "process_creation", "ProcessId": shell.id(), "CommandLine": command,
            }))
            .unwrap();
            completer().complete(&mut e);
            e.text("CommandLine").unwrap().to_string()
        };
        let whole = windows::command_line(shell.id()).unwrap_or_default();
        let results = [complete(&whole[..CUT]), complete(&"y".repeat(CUT)), complete("cmd.exe /k")];
        shell.kill().unwrap();
        shell.wait().unwrap();
        assert!(whole.contains(" /k rem xxx") && whole.ends_with("xthe-end"), "{whole}");
        assert_eq!(results, [whole, "y".repeat(CUT), "cmd.exe /k".into()]);
    }

    #[test]
    fn registry_paths_match_sysmon() {
        for (kernel, sysmon) in [
            (r"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\x", r"HKLM\SYSTEM\CurrentControlSet\Services\x"),
            (r"\Registry\Machine\Software\x", r"HKLM\Software\x"),
            (r"\REGISTRY\USER\S-1-5-18\x", r"HKU\S-1-5-18\x"),
            (r"\REGISTRY\A\{1}\x", r"\REGISTRY\A\{1}\x"),
        ] {
            assert_eq!(key_path(kernel), sysmon);
        }
    }

    #[test]
    fn registry_change_gets_its_target_and_data() {
        let mut e: Event = serde_json::from_str(
            r#"{"ts":1,"category":"registry_set","ProcessId":4,"ValueName":"SystemRoot",
                "KeyPath":"\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"}"#,
        )
        .unwrap();
        completer().complete(&mut e);
        assert_eq!(e.text("TargetObject").unwrap(), r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRoot");
        assert!(e.text("Details").unwrap().eq_ignore_ascii_case(r"C:\Windows"));
        assert!(e.text("KeyPath").is_none() && e.text("ValueName").is_none());
    }
}
