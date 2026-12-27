//! Takes a file away without destroying it: a scrambled copy is kept, which
//! can neither run nor alarm the antivirus, and can be put back.

use super::wide;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::{FileTimesExt, MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;

const MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// Owns the files that make up Windows.
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Item {
    /// Empty for a file that was only looked at.
    #[serde(default)]
    pub id: String,
    pub path: String,
    pub sha256: String,
    pub size: u64,
    /// Milliseconds since 1970.
    pub created: u64,
    pub modified: u64,
}

/// Opens exactly the file that the path names. As the system account we could
/// be led anywhere by a link that the file's owner puts in its place.
fn open(path: &str, access: u32) -> Result<File> {
    let file = OpenOptions::new()
        .access_mode(access)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| match e.raw_os_error().map(|c| c as u32) {
            Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => anyhow::anyhow!("The file no longer exists."),
            Some(ERROR_SHARING_VIOLATION) => anyhow::anyhow!("Another program is writing to it. Stop that one first."),
            _ => anyhow::anyhow!("Windows does not allow opening it: {e}"),
        })?;
    let about = file.metadata()?;
    if about.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !about.is_file() {
        bail!("Refused: that is a link or a folder, not a file.");
    }
    check_place(&file, path)?;
    Ok(file)
}

fn check_place(file: &File, path: &str) -> Result<()> {
    let real = real_path(file)?;
    if !real.eq_ignore_ascii_case(path) {
        bail!("Refused: a link leads from there to {real}.");
    }
    Ok(())
}

fn real_path(file: &File) -> Result<String> {
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: the buffer and its length match.
    let n = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) };
    if n == 0 || n as usize >= buf.len() {
        bail!("cannot tell where the file is: {}", std::io::Error::last_os_error());
    }
    let path = String::from_utf16_lossy(&buf[..n as usize]);
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    Ok(path.strip_prefix(r"UNC\").map_or_else(|| path.to_string(), |rest| format!(r"\\{rest}")))
}

fn belongs_to_windows(file: &File) -> Result<bool> {
    let (mut owner, mut descriptor): (PSID, PSECURITY_DESCRIPTOR) = (null_mut(), null_mut());
    // SAFETY: the owner points into the descriptor, and both texts and the
    // descriptor are freed once.
    unsafe {
        let status = GetSecurityInfo(
            file.as_raw_handle(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null_mut(),
            null_mut(), null_mut(), &mut descriptor,
        );
        if status != 0 {
            bail!("cannot tell who owns the file: {}", std::io::Error::from_raw_os_error(status as i32));
        }
        let mut installer: PSID = null_mut();
        let known = ConvertStringSidToSidW(wide(TRUSTED_INSTALLER).as_ptr(), &mut installer) != 0;
        let same = known && EqualSid(owner, installer) != 0;
        LocalFree(installer);
        LocalFree(descriptor);
        Ok(same)
    }
}

/// The same bytes turn a file into its scrambled form and back. This hides it
/// from antivirus and stops it from running; it keeps no secret.
struct Scrambler {
    seed: [u8; 32],
    block: [u8; 32],
    at: u64,
}

impl Scrambler {
    fn new(id: &str) -> Scrambler {
        Scrambler { seed: Sha256::digest(id).into(), block: [0; 32], at: 0 }
    }

    fn apply(&mut self, data: &mut [u8]) {
        for byte in data {
            let place = (self.at % 32) as usize;
            if place == 0 {
                let counter = (self.at / 32).to_le_bytes();
                self.block = Sha256::new().chain_update(self.seed).chain_update(counter).finalize().into();
            }
            *byte ^= self.block[place];
            self.at += 1;
        }
    }
}

/// Copies everything, scrambled if asked. Returns the fingerprint of the
/// unscrambled content.
fn copy(from: &mut File, mut to: Option<&mut File>, scrambler: Option<Scrambler>, back: bool) -> Result<(String, u64)> {
    let (mut hash, mut size) = (Sha256::new(), 0);
    let mut scrambler = scrambler;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let data = &mut buf[..n];
        if !back {
            hash.update(&*data);
        }
        if let Some(s) = &mut scrambler {
            s.apply(data);
        }
        if back {
            hash.update(&*data);
        }
        if let Some(to) = &mut to {
            to.write_all(data)?;
        }
        size += n as u64;
    }
    Ok((hash.finalize().iter().map(|b| format!("{b:02x}")).collect(), size))
}

fn describe(file: &File, path: &str, sha256: String, size: u64) -> Result<Item> {
    let about = file.metadata()?;
    let ms = |t: std::io::Result<SystemTime>| {
        t.ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as u64)
    };
    let (created, modified) = (ms(about.created()), ms(about.modified()));
    Ok(Item { id: String::new(), path: path.into(), sha256, size, created, modified })
}

pub fn fingerprint(path: &str) -> Result<Item> {
    let mut file = open(path, GENERIC_READ)?;
    if file.metadata()?.len() > MAX_BYTES {
        bail!("The file is larger than 1 GB.");
    }
    let (sha256, size) = copy(&mut file, None, None, false)?;
    describe(&file, path, sha256, size)
}

/// Refuses files that Windows or the sensor needs.
fn refuse_needed(file: &File, path: &str, folder: &Path) -> Result<()> {
    if belongs_to_windows(file)? {
        bail!("Refused: the file is a part of Windows.");
    }
    if is_ours(path, folder) {
        bail!("Refused: the file belongs to PIDboss.");
    }
    Ok(())
}

/// Whether it lies where the sensor keeps its program, key and data.
pub fn is_ours(path: &str, folder: &Path) -> bool {
    let home = folder.parent().map(|p| p.to_string_lossy().to_lowercase()).unwrap_or_default();
    let own = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.to_string_lossy().to_lowercase()));
    let lower = path.to_lowercase();
    [Some(home), own].into_iter().flatten().any(|f| !f.is_empty() && lower.starts_with(&format!("{f}\\")))
}

/// The fingerprint of a program that may be kept from starting.
pub fn blockable(path: &str, folder: &Path) -> Result<Item> {
    refuse_needed(&open(path, GENERIC_READ)?, path, folder)?;
    let item = fingerprint(path)?;
    if item.size == 0 {
        bail!("The file is empty.");
    }
    // Attackers like to work with renamed copies of Windows' own programs.
    // Blocking the copy would block the original, too.
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()));
    for place in ["", "System32", "SysWOW64", r"System32\wbem", r"System32\WindowsPowerShell\v1.0"] {
        for entry in fs::read_dir(system.join(place)).into_iter().flatten().flatten() {
            if entry.metadata().is_ok_and(|m| m.is_file() && m.len() == item.size) {
                let same = File::open(entry.path()).ok().and_then(|mut f| copy(&mut f, None, None, false).ok());
                if same.is_some_and(|(sha256, _)| sha256 == item.sha256) {
                    let name = entry.file_name();
                    bail!("Refused: it is a copy of {}, which Windows needs. Quarantine this copy instead.", name.display());
                }
            }
        }
    }
    Ok(item)
}

pub fn take(path: &str, folder: &Path) -> Result<Item> {
    let mut file = open(path, GENERIC_READ | DELETE)?;
    refuse_needed(&file, path, folder)?;
    if file.metadata()?.len() > MAX_BYTES {
        bail!("The file is larger than 1 GB.");
    }
    fs::create_dir_all(folder).context("preparing the quarantine")?;
    let id = format!("{:x}", SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos());
    let (kept, card) = (folder.join(format!("{id}.bin")), folder.join(format!("{id}.json")));
    let item = (|| {
        let mut copied = File::create_new(&kept)?;
        let (sha256, size) = copy(&mut file, Some(&mut copied), Some(Scrambler::new(&id)), false)?;
        copied.sync_all()?;
        let item = Item { id: id.clone(), ..describe(&file, path, sha256, size)? };
        fs::write(&card, serde_json::to_vec_pretty(&item)?)?;
        delete(&file)?;
        anyhow::Ok(item)
    })();
    if item.is_err() {
        fs::remove_file(&kept).ok();
        fs::remove_file(&card).ok();
    }
    item
}

/// Deletes the open file itself, whatever its path means by now.
fn delete(file: &File) -> Result<()> {
    let how = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    let size = size_of::<FILE_DISPOSITION_INFO_EX>() as u32;
    // SAFETY: the structure matches the kind of information and its size.
    let ok = unsafe {
        SetFileInformationByHandle(file.as_raw_handle(), FileDispositionInfoEx, (&raw const how).cast(), size)
    };
    if ok == 0 {
        let e = std::io::Error::last_os_error();
        bail!("The file is in use, probably because the program runs. Stop it first. ({e})");
    }
    Ok(())
}

pub fn restore(id: &str, folder: &Path) -> Result<Item> {
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("that is not the name of a quarantined file");
    }
    let (kept, card) = (folder.join(format!("{id}.bin")), folder.join(format!("{id}.json")));
    let item: Item = serde_json::from_slice(&fs::read(&card).context("It is no longer in quarantine.")?)?;
    let mut from = File::open(&kept).context("opening the kept copy")?;
    let mut to = OpenOptions::new()
        .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .create_new(true)
        .write(true)
        .open(&item.path)
        .map_err(|e| match e.raw_os_error().map(|c| c as u32) {
            Some(ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS) => anyhow::anyhow!("Another file has taken its place."),
            Some(ERROR_PATH_NOT_FOUND) => anyhow::anyhow!("Its folder no longer exists."),
            _ => anyhow::anyhow!("Windows does not allow writing there: {e}"),
        })?;
    let result = (|| {
        // The folder may lead elsewhere by now.
        check_place(&to, &item.path)?;
        let (sha256, _) = copy(&mut from, Some(&mut to), Some(Scrambler::new(id)), true)?;
        if sha256 != item.sha256 {
            bail!("The kept copy is damaged.");
        }
        // Its dates may matter to whoever looks into this.
        let time = |ms| UNIX_EPOCH + Duration::from_millis(ms);
        to.set_times(FileTimes::new().set_modified(time(item.modified)).set_created(time(item.created))).ok();
        Ok(())
    })();
    if let Err(e) = result {
        delete(&to).ok();
        return Err(e);
    }
    drop((from, to));
    fs::remove_file(kept).ok();
    fs::remove_file(card).ok();
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(name: &str) -> (PathBuf, PathBuf) {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let base = PathBuf::from(base.to_string_lossy().trim_start_matches(r"\\?\"));
        let base = base.join(format!("edr-quarantine-{name}-{}", std::process::id()));
        fs::remove_dir_all(&base).ok();
        fs::create_dir_all(base.join("user")).unwrap();
        (base.join("user"), base.join("sensor").join("quarantine"))
    }

    #[test]
    fn a_file_is_taken_and_put_back_unchanged() {
        let (user, kept) = place("round");
        let path = user.join("bad.exe").to_string_lossy().to_string();
        let content: Vec<u8> = (0..700_000u32).flat_map(|i| i.to_le_bytes()).collect();
        fs::write(&path, &content).unwrap();
        let looked = fingerprint(&path).unwrap();
        let item = take(&path, &kept).unwrap();
        assert!(!Path::new(&path).exists());
        assert_eq!((&looked.sha256, looked.size), (&item.sha256, content.len() as u64));
        let scrambled = fs::read(kept.join(format!("{}.bin", item.id))).unwrap();
        assert!(scrambled.len() == content.len() && scrambled[..64] != content[..64]);

        fs::write(&path, "new").unwrap();
        assert!(restore(&item.id, &kept).unwrap_err().to_string().contains("taken its place"));
        assert_eq!(fs::read(&path).unwrap(), b"new", "untouched");
        fs::remove_file(&path).unwrap();
        restore(&item.id, &kept).unwrap();
        assert_eq!(fs::read(&path).unwrap(), content);
        let back = fingerprint(&path).unwrap();
        assert_eq!((back.created, back.modified), (looked.created, looked.modified));
        assert!(restore(&item.id, &kept).is_err(), "only once");
        assert!(restore(r"..\x", &kept).is_err());
        fs::remove_dir_all(user.parent().unwrap()).unwrap();
    }

    #[test]
    fn links_do_not_lead_us_astray() {
        let (user, kept) = place("links");
        let (real, link) = (user.join("real"), user.join("link"));
        fs::create_dir(&real).unwrap();
        fs::write(real.join("a.txt"), "precious").unwrap();
        // Unlike symbolic links, any user can make a junction.
        let made = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&real).output().unwrap();
        assert!(made.status.success());
        let through = link.join("a.txt").to_string_lossy().to_string();
        assert!(take(&through, &kept).unwrap_err().to_string().contains("link leads"));
        assert!(real.join("a.txt").exists());

        // The folder is swapped for a link between taking and putting back.
        let folder = user.join("swap");
        fs::create_dir(&folder).unwrap();
        let path = folder.join("b.txt").to_string_lossy().to_string();
        fs::write(&path, "bad").unwrap();
        let item = take(&path, &kept).unwrap();
        fs::remove_dir(&folder).unwrap();
        std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&folder).arg(&real).output().unwrap();
        assert!(restore(&item.id, &kept).unwrap_err().to_string().contains("link leads"));
        assert!(!real.join("b.txt").exists(), "nothing is left behind");
        fs::remove_dir(&link).unwrap();
        fs::remove_dir(&folder).unwrap();
        fs::remove_dir_all(user.parent().unwrap()).unwrap();
    }

    #[test]
    fn windows_and_missing_files_are_refused() {
        let (user, kept) = place("refuse");
        let notepad = std::env::var("SystemRoot").unwrap() + r"\System32\notepad.exe";
        assert!(take(&notepad, &kept).is_err());
        assert!(Path::new(&notepad).exists());
        let missing = user.join("no.exe").to_string_lossy().to_string();
        assert!(take(&missing, &kept).unwrap_err().to_string().contains("no longer exists"));
        fs::remove_dir_all(user.parent().unwrap()).unwrap();
    }

    #[test]
    fn copies_of_windows_programs_are_not_blocked() {
        let (user, kept) = place("block");
        let copied = user.join("invoice.exe").to_string_lossy().to_string();
        let system = std::env::var("SystemRoot").unwrap() + r"\System32\";
        assert!(blockable(&format!("{system}PING.EXE"), &kept).is_err());
        fs::write(&copied, fs::read(format!("{system}PING.EXE")).unwrap()).unwrap();
        assert!(blockable(&copied, &kept).unwrap_err().to_string().to_lowercase().contains("copy of ping.exe"));
        fs::write(&copied, "something of their own").unwrap();
        assert_eq!(blockable(&copied, &kept).unwrap().size, 22);
        assert!(blockable(&std::env::current_exe().unwrap().to_string_lossy(), &kept).is_err(), "the sensor");
        fs::remove_dir_all(user.parent().unwrap()).unwrap();
    }
}
