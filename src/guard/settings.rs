//! How Windows must have our two services on record, and putting that right.
//!
//! What is there beyond what we wrote counts as a fault, too: a dependency on
//! something that does not exist, or a list of rights without any, keeps a
//! service from working just as well as switching it off.

use super::registry::{self, Key, Values};
use crate::respond::wide;
use crate::service::{self, Handle, Part};
use std::collections::BTreeMap;
use std::io;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::{DELETE, WRITE_DAC};
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::System::Services::*;

/// Administrators may look, start it, and change these rights. Only Windows'
/// own account, and so our services, may stop, change or delete it. Others can
/// look, but not send it messages of ours.
const LOCKED: &str = "D:(A;;CCLCSWRPLOCRRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)";
/// While the portal allows stopping.
const OPEN: &str = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)";

/// Windows marks a service this way that is to go once it has stopped.
const DOOMED: &str = "DeleteFlag";
const PROGRAMS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

/// Memory that Windows allocated for a security descriptor or its text.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: Windows gave it to us to free.
        unsafe { LocalFree(self.0) };
    }
}

fn descriptor(text: &str) -> io::Result<Local> {
    let mut out = null_mut();
    // SAFETY: the text is null-terminated, and what we get is ours to free.
    let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(text).as_ptr(), 1, &mut out, null_mut()) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(Local(out)) }
}

/// Who may do what, in the one way Windows writes it.
///
/// # Safety
/// `raw` must point to a whole security descriptor.
unsafe fn describe(raw: PSECURITY_DESCRIPTOR) -> Option<String> {
    let (mut text, mut n) = (null_mut(), 0);
    // SAFETY: promised by the caller; what we get is ours to free, and Windows
    // tells its length.
    unsafe {
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(raw, 1, DACL_SECURITY_INFORMATION, &mut text, &mut n);
        if ok == 0 {
            return None;
        }
        let whole = Local(text.cast());
        let units = std::slice::from_raw_parts(whole.0.cast::<u16>(), n as usize);
        Some(String::from_utf16_lossy(units).trim_end_matches('\0').to_string())
    }
}

fn canonical(text: &str) -> Option<String> {
    // SAFETY: Windows made this one.
    unsafe { describe(descriptor(text).ok()?.0) }
}

/// Lets administrators stop, change and delete the service, or not.
pub fn protect(service: &Handle, locked: bool) -> io::Result<()> {
    let rights = descriptor(if locked { LOCKED } else { OPEN })?;
    // SAFETY: a whole descriptor that outlives the call.
    service::check(unsafe { SetServiceObjectSecurity(service.raw(), DACL_SECURITY_INFORMATION, rights.0) })
}

/// How Windows writes down what [`service::configure`] tells it.
fn wanted(part: Part) -> BTreeMap<&'static str, (u32, Vec<u8>)> {
    let number = |n: u32| (REG_DWORD, n.to_le_bytes().to_vec());
    let mut actions = vec![service::FORGET, 0, 0, service::RESTARTS.len() as u32, 20];
    for delay in service::RESTARTS {
        actions.extend([SC_ACTION_RESTART as u32, delay]);
    }
    let actions = actions.iter().flat_map(|n| n.to_le_bytes()).collect();
    BTreeMap::from([
        ("Type", number(SERVICE_WIN32_OWN_PROCESS)),
        ("Start", number(SERVICE_AUTO_START)),
        ("ErrorControl", number(SERVICE_ERROR_NORMAL)),
        ("ImagePath", (REG_EXPAND_SZ, registry::text(&part.command_line()))),
        ("DisplayName", (REG_SZ, registry::text(part.title()))),
        ("ObjectName", (REG_SZ, registry::text("LocalSystem"))),
        ("Description", (REG_SZ, registry::text(part.about()))),
        ("FailureActions", (REG_BINARY, actions)),
        ("FailureActionsOnNonCrashFailures", number(1)),
    ])
}

pub fn key(part: Part) -> String {
    format!(r"SYSTEM\CurrentControlSet\Services\{}", part.name())
}

#[derive(Debug, Default, PartialEq)]
pub struct Faults {
    /// It goes as soon as it stops.
    pub doomed: bool,
    /// What is not as it should be, in words.
    pub changed: Vec<String>,
}

impl Faults {
    pub fn none(&self) -> bool {
        !self.doomed && self.changed.is_empty()
    }
}

/// `None` if Windows has no record of the service.
pub fn faults(part: Part) -> io::Result<Option<Faults>> {
    let Some(key) = Key::open(&key(part), KEY_READ)? else { return Ok(None) };
    let mut faults = compare(&wanted(part), &key.values()?);
    if !rights(part)?.is_some_and(|r| mean(&r, LOCKED)) {
        faults.changed.push("who may stop, change and delete it".into());
    }
    if Key::open(&format!(r"{}\TriggerInfo", self::key(part)), KEY_READ)?.is_some() {
        faults.changed.push("when it starts".into());
    }
    Ok(Some(faults))
}

/// Who may do what with the service, as Windows stores it.
fn rights(part: Part) -> io::Result<Option<Vec<u8>>> {
    let Some(key) = Key::open(&format!(r"{}\Security", key(part)), KEY_READ)? else { return Ok(None) };
    Ok(key.values()?.remove("Security").map(|(_, data)| data))
}

/// After the portal allowed stopping, we may have ended before we could take
/// that back. Then it is no sign of an attack.
pub fn close(part: Part) -> io::Result<()> {
    match rights(part)? {
        Some(rights) if mean(&rights, OPEN) => service::protect(part, true),
        _ => Ok(()),
    }
}

fn compare(wanted: &BTreeMap<&'static str, (u32, Vec<u8>)>, there: &Values) -> Faults {
    let mut faults = Faults { doomed: there.contains_key(DOOMED), changed: Vec::new() };
    for (name, (kind, data)) in wanted {
        match there.get(*name) {
            Some((k, d)) if (k, d) == (kind, data) => {}
            Some((k, d)) => faults.changed.push(format!("{name} = {}, not {}", registry::show(*k, d), registry::show(*kind, data))),
            None => faults.changed.push(format!("{name} is missing")),
        }
    }
    for (name, (kind, data)) in there {
        if !wanted.contains_key(name.as_str()) && name != DOOMED {
            faults.changed.push(format!("{name} = {} was added", registry::show(*kind, data)));
        }
    }
    faults
}

/// Whether these stored rights are the same as those written down in `text`.
fn mean(data: &[u8], text: &str) -> bool {
    // Self-relative, as Windows stores it. Copied, so that it is aligned.
    let mut units = vec![0u64; data.len() / 8 + 1];
    // SAFETY: the copy fits. Windows checks the descriptor before reading it.
    let there = unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), units.as_mut_ptr().cast(), data.len());
        let raw: PSECURITY_DESCRIPTOR = units.as_mut_ptr().cast();
        if IsValidSecurityDescriptor(raw) == 0 || GetSecurityDescriptorLength(raw) as usize > data.len() {
            return false;
        }
        describe(raw)
    };
    there.is_some() && there == canonical(text)
}

/// Puts the record right, and tells what was wrong with it. Not for a service
/// that is gone or about to go; that one has to be made anew.
pub fn mend(part: Part) -> io::Result<Vec<String>> {
    let Some(faults) = faults(part)? else { return Ok(Vec::new()) };
    if faults.changed.is_empty() {
        return Ok(Vec::new());
    }
    // Windows keeps a copy in memory, which counts until the next start of the
    // PC. The registry counts from then on. So both must be right.
    let told = tell_windows(part);
    let written = write_down(part);
    told.and(written)?;
    Ok(faults.changed)
}

fn tell_windows(part: Part) -> io::Result<()> {
    let manager = Handle::manager(SC_MANAGER_CONNECT)?;
    let whole = SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG | SERVICE_START | WRITE_DAC;
    let service = match Handle::named(&manager, part.name(), whole) {
        // Someone may have taken our rights, but not the right to give rights.
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            if let Some(service) = Handle::named(&manager, part.name(), WRITE_DAC)? {
                protect(&service, true)?;
            }
            Handle::named(&manager, part.name(), whole)?
        }
        service => service?,
    };
    let Some(service) = service else { return Ok(()) };
    service::configure(&service, part)?;
    protect(&service, true)
}

fn write_down(part: Part) -> io::Result<()> {
    let Some(key) = Key::open(&key(part), KEY_READ | KEY_WRITE)? else { return Ok(()) };
    let (wanted, there) = (wanted(part), key.values()?);
    for (name, (kind, data)) in &wanted {
        if there.get(*name) != Some(&(*kind, data.clone())) {
            key.set(name, *kind, data)?;
        }
    }
    for name in there.keys().filter(|n| !wanted.contains_key(n.as_str()) && *n != DOOMED) {
        key.delete_value(name)?;
    }
    key.delete_tree("TriggerInfo")
}

/// Windows starts another program in our place if this list says so. Tells
/// which of our programs were on it.
pub fn unbar() -> io::Result<Vec<Part>> {
    let mut barred = Vec::new();
    for part in Part::BOTH {
        let name = part.file();
        if Key::open(&format!(r"{PROGRAMS}\{name}"), KEY_READ)?.is_some() {
            if let Some(list) = Key::open(PROGRAMS, KEY_READ | KEY_WRITE | DELETE)? {
                list.delete_tree(name)?;
                barred.push(part);
            }
        }
    }
    Ok(barred)
}

/// The key that [`unbar`] looks at.
pub const BARRED: &str = PROGRAMS;

#[cfg(test)]
mod tests {
    use super::*;

    fn there() -> Values {
        wanted(Part::Sensor).into_iter().map(|(name, value)| (name.to_string(), value)).collect()
    }

    #[test]
    fn whatever_is_not_ours_is_a_fault() {
        let wanted = wanted(Part::Sensor);
        assert!(compare(&wanted, &there()).none());

        let mut off = there();
        off.insert("Start".into(), (REG_DWORD, 4u32.to_le_bytes().to_vec()));
        assert_eq!(compare(&wanted, &off).changed, ["Start = 4, not 2"]);

        let mut other = there();
        other.insert("ImagePath".into(), (REG_EXPAND_SZ, registry::text(r"C:\x.exe")));
        assert!(compare(&wanted, &other).changed[0].starts_with(r"ImagePath = C:\x.exe, not "));

        let mut waits = there();
        waits.insert("DependOnService".into(), (REG_MULTI_SZ, registry::text("NoSuchThing\0")));
        waits.remove("FailureActions");
        assert_eq!(compare(&wanted, &waits).changed, ["FailureActions is missing", "DependOnService = NoSuchThing was added"]);

        let mut going = there();
        going.insert(DOOMED.into(), (REG_DWORD, 1u32.to_le_bytes().to_vec()));
        assert_eq!(compare(&wanted, &going), Faults { doomed: true, changed: vec![] });
    }

    #[test]
    fn rights_are_compared_by_what_they_mean() {
        let bytes = |text: &str| {
            let raw = descriptor(text).unwrap();
            // SAFETY: Windows made it and tells its length.
            unsafe { std::slice::from_raw_parts(raw.0.cast::<u8>(), GetSecurityDescriptorLength(raw.0) as usize).to_vec() }
        };
        assert!(mean(&bytes(LOCKED), LOCKED) && mean(&bytes(OPEN), OPEN));
        // An owner or a list of what to log makes no difference.
        assert!(mean(&bytes(&format!("O:SYG:SY{LOCKED}S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)")), LOCKED));
        for other in [&bytes(OPEN)[..], &bytes("D:(A;;CC;;;BA)"), &[1, 0, 4], &[]] {
            assert!(!mean(other, LOCKED));
        }
    }
}
