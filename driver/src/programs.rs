//! Keeps blocked programs from starting.
//!
//! Windows asks us about every new process. Nearly always the answer comes
//! from the size of its file alone; only a file as large as a blocked one is
//! read.

use crate::guard;
use crate::layout::Program;
use crate::sys::*;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr::{null, null_mut};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use sha2::{Digest, Sha256};

pub const MAX: usize = 256;
const PIECE: usize = 64 * 1024;
/// Room for the longest name that Windows allows.
const NAME: usize = 66 * 1024;
/// What the person who starts it reads: blocked by the administrator.
const REFUSED: NTSTATUS = 0xC000_0361_u32 as i32;

/// The kind of memory for what is only used while files can be read.
const MAY_BE_ON_DISK: u64 = 0x100;
const OPEN_EXISTING: u32 = 1;
const SHARE_ALL: u32 = 7;
/// Read its data, and wait for that.
const READ: u32 = 0x0001 | 0x0010_0000;
/// From front to back, waiting, and never a folder.
const HOW: u32 = 0x04 | 0x20 | 0x40;
/// Case does not matter, and the handle is out of reach for programs.
const FIND: u32 = 0x40 | 0x200;

/// Only touched while `LOCK` is held.
struct List(UnsafeCell<[Program; MAX]>);
// SAFETY: see above.
unsafe impl Sync for List {}

static LIST: List = List(UnsafeCell::new([Program { size: 0, sha256: [0; 32] }; MAX]));
static COUNT: AtomicU32 = AtomicU32::new(0);
static REFUSALS: AtomicU64 = AtomicU64::new(0);

struct Lock(UnsafeCell<i32>);
// SAFETY: made for this.
unsafe impl Sync for Lock {}
static LOCK: Lock = Lock(UnsafeCell::new(0));

/// Runs `work` on the blocked programs. It must be short and must not touch
/// memory that Windows may have put on disk.
fn look<T>(work: impl FnOnce(&[Program]) -> T) -> T {
    // SAFETY: the lock is ours to use, and is given back below.
    unsafe {
        let before = ExAcquireSpinLockShared(LOCK.0.get());
        let result = work(&(&*LIST.0.get())[..COUNT.load(SeqCst) as usize]);
        ExReleaseSpinLockShared(LOCK.0.get(), before);
        result
    }
}

pub fn count() -> u32 {
    COUNT.load(SeqCst)
}

pub fn refused() -> u64 {
    REFUSALS.load(SeqCst)
}

/// Takes a new list. `input` is in memory that always stays in place.
pub fn replace(input: &[u8]) -> bool {
    let (one, n) = (size_of::<Program>(), input.len() / size_of::<Program>());
    if !input.len().is_multiple_of(one) || n > MAX {
        return false;
    }
    // SAFETY: the lengths were checked, and nobody else has the lock.
    unsafe {
        let before = ExAcquireSpinLockExclusive(LOCK.0.get());
        core::ptr::copy_nonoverlapping(input.as_ptr(), LIST.0.get().cast::<u8>(), n * one);
        COUNT.store(n as u32, SeqCst);
        ExReleaseSpinLockExclusive(LOCK.0.get(), before);
    }
    true
}

/// Windows calls this, at a moment when files can be read, for each process
/// that is about to start or has ended.
pub unsafe extern "system" fn on_process(_: PEPROCESS, id: HANDLE, new: *mut PS_CREATE_NOTIFY_INFO) {
    if new.is_null() {
        guard::forget(id as usize);
        return;
    }
    if count() == 0 || (*new).FileObject.is_null() {
        return;
    }
    let mut size = 0;
    if FsRtlGetFileSize((*new).FileObject, &mut size) < 0 {
        return;
    }
    if !look(|list| list.iter().any(|p| p.size == size as u64)) {
        return;
    }
    let Some(found) = fingerprint((*new).FileObject.cast()) else { return };
    if look(|list| list.iter().any(|p| p.size == size as u64 && p.sha256 == found)) {
        (*new).CreationStatus = REFUSED;
        REFUSALS.fetch_add(1, SeqCst);
    }
}

/// Memory that is given back by itself.
struct Memory(*mut c_void);

impl Memory {
    fn new(size: usize) -> Option<Memory> {
        // SAFETY: plain call. This kind may be put on disk; it is only used
        // where that is allowed.
        let p = unsafe { ExAllocatePool2(MAY_BE_ON_DISK, size, TAG) };
        (!p.is_null()).then_some(Memory(p))
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: we own it.
        unsafe { ExFreePoolWithTag(self.0, TAG) };
    }
}

struct Opened(HANDLE, Files);

impl Drop for Opened {
    fn drop(&mut self) {
        // SAFETY: we own it.
        unsafe { (self.1.close)(self.0) };
    }
}

unsafe fn fingerprint(file: *const c_void) -> Option<[u8; 32]> {
    let files = Files::get()?;
    let name = Memory::new(NAME)?;
    let about: *mut OBJECT_NAME_INFORMATION = name.0.cast();
    let mut needed = 0;
    if ObQueryNameString(file, about, NAME as u32, &mut needed) < 0 || (*about).Name.Length == 0 {
        return None;
    }
    let mut which: OBJECT_ATTRIBUTES = core::mem::zeroed();
    which.Length = size_of::<OBJECT_ATTRIBUTES>() as u32;
    which.ObjectName = &raw mut (*about).Name;
    which.Attributes = FIND;
    let (mut handle, mut result): (HANDLE, IO_STATUS_BLOCK) = (null_mut(), core::mem::zeroed());
    let status = (files.create)(
        &mut handle, READ, &which, &mut result, null(), 0, SHARE_ALL, OPEN_EXISTING, HOW, null(), 0,
    );
    if status < 0 {
        return None;
    }
    let opened = Opened(handle, files);
    let piece = Memory::new(PIECE)?;
    let mut hash = Sha256::new();
    loop {
        let status = (files.read)(
            opened.0, null_mut(), null(), null(), &mut result, piece.0, PIECE as u32, null(), null(),
        );
        if status == STATUS_END_OF_FILE {
            return Some(hash.finalize().into());
        }
        if status < 0 {
            return None;
        }
        hash.update(core::slice::from_raw_parts(piece.0.cast::<u8>(), result.Information.min(PIECE)));
    }
}
