//! Detections that need memory across events, which a single-event rule
//! cannot express.

use crate::event::Event;
use crate::proctree::ProcId;
use std::collections::{HashMap, HashSet, VecDeque};

const WINDOW_MS: u64 = 10_000;
const MIN_FILES: usize = 20;
const MIN_DIRS: usize = 3;
const MAX_TRACKED: usize = 512;

/// Types of files that hold people's work. Ransomware is after these, and which
/// of them there are is not the attacker's choice. Programs rename files of
/// their own all the time.
#[rustfmt::skip]
const WORK: [&str; 104] = [
    // documents and mail
    "doc", "docm", "docx", "dot", "dotx", "xls", "xlsb", "xlsm", "xlsx", "ppt", "pptm", "pptx", "pps", "ppsx",
    "odt", "ods", "odp", "rtf", "pdf", "txt", "md", "csv", "epub", "one", "pub", "vsd", "vsdx", "mpp", "xps",
    "pst", "ost", "msg", "eml", "vcf", "ics",
    // pictures, sound and video
    "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic", "svg", "psd", "ai", "indd", "eps",
    "raw", "cr2", "cr3", "nef", "arw", "dng", "mp3", "wav", "flac", "m4a", "ogg", "wma",
    "mp4", "mov", "avi", "mkv", "wmv", "mpg", "webm",
    // archives, databases, disks and keys
    "zip", "rar", "7z", "tar", "gz", "iso", "db", "sql", "sqlite", "mdb", "accdb", "mdf", "ldf", "dbf",
    "vhd", "vhdx", "vmdk", "vdi", "qcow2", "kdbx", "pfx", "p12", "pem",
    // design and source code
    "dwg", "dxf", "blend", "skp", "c", "cpp", "cs", "java", "py", "js", "ts", "php", "html",
];

struct Rename {
    ts: u64,
    source: String,
    dir: String,
    extension: String,
}

/// Flags a process that quickly gives many files of people's work, across
/// several folders, the same new extension: the usual footprint of ransomware.
///
/// Known gap: ransomware that encrypts in place without renaming.
#[derive(Default)]
pub struct MassRename {
    recent: HashMap<ProcId, VecDeque<Rename>>,
}

impl MassRename {
    /// Returns a description when `event` pushes a process over the threshold.
    pub fn observe(&mut self, proc: ProcId, event: &Event) -> Option<String> {
        let renamed = event.category == "file_rename";
        let recent = self.recent.get_mut(&proc).filter(|r| !r.is_empty());
        if !renamed && (event.category != "file_event" || recent.is_none()) {
            return None;
        }
        let target = event.text("TargetFilename")?.to_lowercase();
        if let Some(recent) = recent {
            // A file that is back under its old name was only replaced.
            recent.retain(|r| r.ts + WINDOW_MS >= event.ts && r.source != target);
        }
        if !renamed {
            return None;
        }

        let source = event.text("SourceFilename")?.to_lowercase();
        let (dir, old_name) = split(&source);
        let (new_dir, new_name) = split(&target);
        // Encrypted copies may have carried a temporary ending for a moment.
        let work = old_name.split('.').skip(1).filter(|part| WORK.contains(part)).last()?;
        let extension = new_name.rsplit_once('.').map_or("", |(_, e)| e);
        // `a.js.map.tmp` to `a.js.map`: a program finished writing.
        let finished = old_name.contains(new_name);
        // Windows Installer keeps what it removes until all has gone well.
        let set_aside = extension == "rbf" && new_dir.ends_with(r":\config.msi");
        if extension.is_empty() || extension == work || finished || set_aside {
            return None;
        }

        let queue = self.recent.entry(proc).or_default();
        queue.push_back(Rename {
            ts: event.ts,
            dir: dir.to_string(),
            extension: extension.to_string(),
            source: source.clone(),
        });
        if queue.len() > MAX_TRACKED {
            queue.pop_front();
        }

        let same = || queue.iter().filter(|r| r.extension == extension);
        let files = same().map(|r| &r.source).collect::<HashSet<_>>().len();
        let dirs = same().map(|r| &r.dir).collect::<HashSet<_>>().len();
        (files >= MIN_FILES && dirs >= MIN_DIRS).then(|| {
            format!("{files} files in {dirs} folders renamed to .{extension} within {}s", WINDOW_MS / 1000)
        })
    }

    pub fn retain(&mut self, keep: impl Fn(ProcId) -> bool) {
        self.recent.retain(|id, _| keep(*id));
    }
}

/// Splits a path into folder and file name.
fn split(path: &str) -> (&str, &str) {
    path.rsplit_once('\\').unwrap_or(("", path))
}
