//! Who signed a file, as Windows itself judges it. Never asks the internet,
//! so it does not notice when a certificate has been withdrawn.

use super::windows::{wide, Fact};
use std::ffi::c_void;
use std::fs::File;
use std::mem::{size_of, zeroed};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{CERT_E_EXPIRED, TRUST_E_NOSIGNATURE, TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN};
use windows_sys::Win32::Security::Cryptography::Catalog::*;
use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows_sys::Win32::Security::WinTrust::*;
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};

/// In Sysmon's words, because rules are written for those.
#[derive(Debug, Clone, PartialEq)]
pub struct Signature {
    pub status: &'static str,
    pub signer: String,
}

impl Signature {
    pub fn is_valid(&self) -> bool {
        self.status == "Valid"
    }
}

/// `None` if the file could not be read.
impl Fact for Option<Signature> {
    fn learn(path: &str) -> Self {
        let long = if path.starts_with(r"\\") { path.to_string() } else { format!(r"\\?\{path}") };
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let file = File::options().read(true).share_mode(share).open(long).ok()?;
        let name = wide(path);
        let own = in_file(&file, &name);
        // Most of Windows' own files are signed in a separate catalog.
        Some(if own.status == "Unavailable" { in_catalog(&file, &name).unwrap_or(own) } else { own })
    }
}

fn in_file(file: &File, name: &[u16]) -> Signature {
    // SAFETY: plain data, for which all zeroes is a valid value.
    let mut subject: WINTRUST_FILE_INFO = unsafe { zeroed() };
    subject.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    subject.pcwszFilePath = name.as_ptr();
    subject.hFile = file.as_raw_handle();
    verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut subject })
}

fn in_catalog(file: &File, name: &[u16]) -> Option<Signature> {
    ["SHA256", "SHA1"].into_iter().find_map(|kind| {
        let mut admin = 0;
        // SAFETY: valid text in, and the result is checked.
        let ok = unsafe { CryptCATAdminAcquireContext2(&mut admin, null(), wide(kind).as_ptr(), null(), 0) };
        if ok == 0 {
            return None;
        }
        let found = listed(admin, file, name);
        // SAFETY: we own the context.
        unsafe { CryptCATAdminReleaseContext(admin, 0) };
        found
    })
}

fn listed(admin: isize, file: &File, name: &[u16]) -> Option<Signature> {
    let mut hash = [0u8; 64];
    let mut n = hash.len() as u32;
    // SAFETY: the buffer and its length match, and results are checked. The
    // structures and texts outlive the verification, and the catalog is
    // released after it.
    unsafe {
        if CryptCATAdminCalcHashFromFileHandle2(admin, file.as_raw_handle(), &mut n, hash.as_mut_ptr(), 0) == 0 {
            return None;
        }
        let hash = &mut hash[..n as usize];
        let catalog = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), n, 0, null_mut());
        if catalog == 0 {
            return None;
        }
        let mut info: CATALOG_INFO = zeroed();
        info.cbStruct = size_of::<CATALOG_INFO>() as u32;
        let ok = CryptCATCatalogInfoFromContext(catalog, &mut info, 0);
        let tag = wide(&hash.iter().map(|b| format!("{b:02X}")).collect::<String>());
        let mut subject: WINTRUST_CATALOG_INFO = zeroed();
        subject.cbStruct = size_of::<WINTRUST_CATALOG_INFO>() as u32;
        subject.pcwszCatalogFilePath = (&raw const info.wszCatalogFile).cast();
        subject.pcwszMemberTag = tag.as_ptr();
        subject.pcwszMemberFilePath = name.as_ptr();
        subject.hMemberFile = file.as_raw_handle();
        subject.pbCalculatedFileHash = hash.as_mut_ptr();
        subject.cbCalculatedFileHash = n;
        subject.hCatAdmin = admin;
        let found = (ok != 0).then(|| verify(WTD_CHOICE_CATALOG, WINTRUST_DATA_0 { pCatalog: &mut subject }));
        CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
        found
    }
}

fn verify(kind: u32, subject: WINTRUST_DATA_0) -> Signature {
    // SAFETY: plain data, for which all zeroes is a valid value.
    let mut data: WINTRUST_DATA = unsafe { zeroed() };
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = kind;
    data.Anonymous = subject;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` and what it points to stay valid until the second call,
    // which frees what the first one kept.
    unsafe {
        let nobody = usize::MAX as *mut c_void;
        let code = WinVerifyTrust(nobody, &mut action, (&raw mut data).cast());
        let status = match code {
            0 => "Valid",
            TRUST_E_NOSIGNATURE | TRUST_E_PROVIDER_UNKNOWN | TRUST_E_SUBJECT_FORM_UNKNOWN => "Unavailable",
            CERT_E_EXPIRED => "Expired",
            _ => "Invalid",
        };
        let signer = if status == "Unavailable" { None } else { signer(&data) };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nobody, &mut action, (&raw mut data).cast());
        Signature { status, signer: signer.unwrap_or_else(|| "-".into()) }
    }
}

/// # Safety
/// `data` must come from a verification that has not been closed.
unsafe fn signer(data: &WINTRUST_DATA) -> Option<String> {
    // SAFETY: these only look into what the verification kept, and each result
    // is checked before it is used.
    unsafe {
        let kept = WTHelperProvDataFromStateData(data.hWVTStateData);
        let signer = if kept.is_null() { null_mut() } else { WTHelperGetProvSignerFromChain(kept, 0, 0, 0) };
        let certificate = if signer.is_null() { null_mut() } else { WTHelperGetProvCertFromChain(signer, 0) };
        if certificate.is_null() {
            return None;
        }
        let mut name = [0u16; 256];
        let kind = CERT_NAME_SIMPLE_DISPLAY_TYPE;
        let n = CertGetNameStringW((*certificate).pCert, kind, 0, null(), name.as_mut_ptr(), name.len() as u32);
        (n > 1).then(|| String::from_utf16_lossy(&name[..n as usize - 1]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_signed_from_unsigned_and_changed() {
        let of = |path: &str| Option::<Signature>::learn(path);
        // Signed in a catalog, and in the file itself.
        for file in ["dbghelp.dll", "ntdll.dll", "notepad.exe"] {
            let s = of(&format!(r"C:\Windows\System32\{file}")).unwrap();
            assert!(s.is_valid() && s.signer.starts_with("Microsoft Windows"), "{file}: {s:?}");
        }
        assert_eq!(of(r"C:\no\such.dll"), None);
        let ours = of(std::env::current_exe().unwrap().to_str().unwrap()).unwrap();
        assert_eq!((ours.status, ours.signer.as_str()), ("Unavailable", "-"));

        let mut bytes = std::fs::read(r"C:\Windows\System32\ntdll.dll").unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        let copy = std::env::temp_dir().join(format!("edr-unit-test-signature-{}.bin", std::process::id()));
        std::fs::write(&copy, bytes).unwrap();
        let changed = of(copy.to_str().unwrap()).unwrap();
        std::fs::remove_file(&copy).unwrap();
        assert!(!changed.is_valid(), "{changed:?}");
    }
}
