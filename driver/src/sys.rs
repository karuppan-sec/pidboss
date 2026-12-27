//! Parts of the kernel that we use.

pub use windows_sys::Wdk::Foundation::*;
pub use windows_sys::Wdk::Storage::FileSystem::{FsRtlGetFileSize, ObQueryNameString};
pub use windows_sys::Wdk::System::SystemServices::*;
pub use windows_sys::Win32::Foundation::*;
pub use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use core::ffi::c_void;
use core::mem::transmute;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering::SeqCst};

pub const USER_MODE: i8 = 1;
pub const FILE_DEVICE_UNKNOWN: u32 = 0x22;
/// Our mark on memory that we take: "PIDb".
pub const TAG: u32 = u32::from_le_bytes(*b"PIDb");

#[link(name = "ntoskrnl.exe", kind = "raw-dylib", modifiers = "+verbatim")]
extern "system" {
    pub static PsProcessType: POBJECT_TYPE;
    pub static PsThreadType: POBJECT_TYPE;
}

pub type Create = unsafe extern "system" fn(
    handle: *mut HANDLE, access: u32, attributes: *const OBJECT_ATTRIBUTES, result: *mut IO_STATUS_BLOCK,
    allocate: *const i64, file_attributes: u32, share: u32, disposition: u32, options: u32,
    more: *const c_void, more_length: u32,
) -> NTSTATUS;
pub type Read = unsafe extern "system" fn(
    file: HANDLE, event: HANDLE, routine: *const c_void, context: *const c_void, result: *mut IO_STATUS_BLOCK,
    buffer: *mut c_void, length: u32, offset: *const i64, key: *const u32,
) -> NTSTATUS;
pub type Close = unsafe extern "system" fn(handle: HANDLE) -> NTSTATUS;

/// The kernel's functions for files. `windows-sys` offers the same names from
/// ntdll.dll, which the kernel does not have, and the linker may pick those.
/// So we ask the kernel for them while it loads us.
#[derive(Clone, Copy)]
pub struct Files {
    pub create: Create,
    pub read: Read,
    pub close: Close,
}

static CREATE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static READ: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static CLOSE: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

impl Files {
    /// Asks the kernel. `false` if it lacks one of them.
    ///
    /// # Safety
    /// Only while the driver is being loaded.
    pub unsafe fn find() -> bool {
        const NAMES: [&[u16]; 3] = [&wide::<12>(b"ZwCreateFile"), &wide::<10>(b"ZwReadFile"), &wide::<7>(b"ZwClose")];
        for (place, name) in [&CREATE, &READ, &CLOSE].into_iter().zip(NAMES) {
            place.store(MmGetSystemRoutineAddress(&text(name)).cast(), SeqCst);
        }
        Files::get().is_some()
    }

    pub fn get() -> Option<Files> {
        let [create, read, close] = [&CREATE, &READ, &CLOSE].map(|p| p.load(SeqCst));
        if create.is_null() || read.is_null() || close.is_null() {
            return None;
        }
        // SAFETY: the kernel gave us these addresses for exactly these names.
        unsafe {
            Some(Files {
                create: transmute::<*mut c_void, Create>(create),
                read: transmute::<*mut c_void, Read>(read),
                close: transmute::<*mut c_void, Close>(close),
            })
        }
    }
}

// The compiler calls these by itself, and the kernel has them.
#[allow(dead_code)]
#[link(name = "ntoskrnl.exe", kind = "raw-dylib", modifiers = "+verbatim")]
extern "C" {
    fn memcpy(to: *mut c_void, from: *const c_void, n: usize) -> *mut c_void;
    fn memmove(to: *mut c_void, from: *const c_void, n: usize) -> *mut c_void;
    fn memset(to: *mut c_void, value: i32, n: usize) -> *mut c_void;
    fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> i32;
}

/// Text as the kernel wants it, made while compiling. `N` is its length.
pub const fn wide<const N: usize>(text: &[u8]) -> [u16; N] {
    assert!(text.len() == N);
    let mut out = [0; N];
    let mut i = 0;
    while i < text.len() {
        out[i] = text[i] as u16;
        i += 1;
    }
    out
}

pub fn text(units: &'static [u16]) -> UNICODE_STRING {
    let bytes = 2 * units.len() as u16;
    UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: units.as_ptr().cast_mut() }
}
