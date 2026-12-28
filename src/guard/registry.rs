//! The few things the guard needs from the registry, below HKEY_LOCAL_MACHINE.

use crate::respond::wide;
use std::collections::BTreeMap;
use std::io;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Registry::*;

pub struct Key(HKEY);

// SAFETY: Windows lets any thread use a key.
unsafe impl Send for Key {}

/// Name, kind and content of each value.
pub type Values = BTreeMap<String, (u32, Vec<u8>)>;

fn check(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

impl Key {
    /// `None` if there is no such key.
    pub fn open(path: &str, access: u32) -> io::Result<Option<Key>> {
        let mut key = null_mut();
        let access = access | KEY_WOW64_64KEY;
        // SAFETY: the path is null-terminated; the key is owned below.
        match unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, access, &mut key) } {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_KEY_DELETED => Ok(None),
            code => check(code).map(|()| Some(Key(key))),
        }
    }

    pub fn values(&self) -> io::Result<Values> {
        let mut out = Values::new();
        for i in 0.. {
            // The longest name Windows allows, and more than any setting needs.
            let (mut name, mut data) = (vec![0u16; 16_384], vec![0u8; 65_536]);
            let (mut n, mut size, mut kind) = (name.len() as u32, data.len() as u32, 0);
            // SAFETY: each buffer goes with its length.
            let code = unsafe {
                RegEnumValueW(self.0, i, name.as_mut_ptr(), &mut n, null(), &mut kind, data.as_mut_ptr(), &mut size)
            };
            match code {
                ERROR_NO_MORE_ITEMS => break,
                // Longer than anything we would have written.
                ERROR_MORE_DATA => data.clear(),
                code => {
                    check(code)?;
                    data.truncate(size as usize);
                }
            }
            out.insert(String::from_utf16_lossy(&name[..n as usize]), (kind, data));
        }
        Ok(out)
    }

    pub fn set(&self, name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
        // SAFETY: the name is null-terminated and the data goes with its length.
        check(unsafe { RegSetValueExW(self.0, wide(name).as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) })
    }

    pub fn delete_value(&self, name: &str) -> io::Result<()> {
        // SAFETY: the name is null-terminated.
        check(unsafe { RegDeleteValueW(self.0, wide(name).as_ptr()) })
    }

    /// Deletes a key below this one, with all that is in it.
    pub fn delete_tree(&self, name: &str) -> io::Result<()> {
        // SAFETY: the name is null-terminated.
        match unsafe { RegDeleteTreeW(self.0, wide(name).as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }

    /// Sets the event once something in this key or below it changes.
    pub fn tell_change(&self, event: HANDLE) -> io::Result<()> {
        let what = REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_SECURITY;
        // Without the last flag, it would end with the thread that asked.
        // SAFETY: the caller keeps the event for as long as this key.
        check(unsafe { RegNotifyChangeKeyValue(self.0, 1, what | REG_NOTIFY_THREAD_AGNOSTIC, event, 1) })
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: we own the key.
        unsafe { RegCloseKey(self.0) };
    }
}

/// As the registry stores a text.
pub fn text(value: &str) -> Vec<u8> {
    wide(value).iter().flat_map(|c| c.to_le_bytes()).collect()
}

/// A value the way a person would write it.
pub fn show(kind: u32, data: &[u8]) -> String {
    match (kind, data) {
        (REG_DWORD, &[a, b, c, d]) => u32::from_le_bytes([a, b, c, d]).to_string(),
        (REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ, _) => {
            let units: Vec<u16> = data.as_chunks().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
            String::from_utf16_lossy(&units).trim_end_matches('\0').replace('\0', ", ").chars().take(200).collect()
        }
        _ => format!("{} bytes", data.len()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_windows_keeps_about_a_service() {
        let key = Key::open(r"SYSTEM\CurrentControlSet\Services\EventLog", KEY_READ).unwrap().unwrap();
        let values = key.values().unwrap();
        assert_eq!(show(values["Start"].0, &values["Start"].1), "2");
        assert_eq!(show(values["ObjectName"].0, &values["ObjectName"].1), r"NT AUTHORITY\LocalService");
        assert!(Key::open(r"SOFTWARE\There is no such key", KEY_READ).unwrap().is_none());
    }

    #[test]
    fn texts_survive_the_way_there_and_back() {
        assert_eq!(show(REG_SZ, &text(r#""C:\a b\c.exe" x"#)), r#""C:\a b\c.exe" x"#);
        assert_eq!(show(REG_BINARY, &[1, 2]), "2 bytes");
    }
}
