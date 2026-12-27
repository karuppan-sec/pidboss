//! Keeps the sensor's process whole: whoever opens it gets a handle that can
//! look, but not end, pause or change it. Administrators can still stop the
//! service the proper way, which ends the guard, too.

use crate::allow_unloading;
use crate::sys::*;
use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering::SeqCst};

static PROCESS: AtomicUsize = AtomicUsize::new(0);
static FENDED: AtomicU64 = AtomicU64::new(0);
static REGISTERED: AtomicPtr<c_void> = AtomicPtr::new(null_mut());

/// Our place among other drivers that do the same.
const PLACE: &[u16] = &wide::<12>(b"385201.70411");

/// End, start a thread, change memory, copy handles, start programs in its
/// name, change settings, pause.
const PROCESS_RIGHTS: u32 = 0x0001 | 0x0002 | 0x0008 | 0x0020 | 0x0040 | 0x0080 | 0x0100 | 0x0200 | 0x0800;
/// End, pause, change registers, change settings, act in its name.
const THREAD_RIGHTS: u32 = 0x0001 | 0x0002 | 0x0010 | 0x0020 | 0x0080 | 0x0100 | 0x0200 | 0x0400;

pub fn process() -> usize {
    PROCESS.load(SeqCst)
}

pub fn fended() -> u64 {
    FENDED.load(SeqCst)
}

fn caller() -> usize {
    // SAFETY: plain call.
    unsafe { PsGetCurrentProcessId() as usize }
}

/// While the sensor is guarded, nobody else may give orders. Otherwise malware
/// with the rights of the system could take the guard for itself.
pub fn may_order() -> bool {
    [0, caller()].contains(&process())
}

/// Guards the calling process, or ends that. `false` if another one is guarded.
pub fn set(on: bool) -> bool {
    let caller = caller();
    if !on {
        forget(caller);
        return true;
    }
    match PROCESS.compare_exchange(0, caller, SeqCst, SeqCst) {
        Ok(_) => {
            allow_unloading(false);
            true
        }
        Err(guarded) => guarded == caller,
    }
}

/// Its number may soon belong to another process.
pub fn forget(process: usize) {
    if PROCESS.compare_exchange(process, 0, SeqCst, SeqCst).is_ok() {
        allow_unloading(true);
    }
}

pub unsafe fn begin() -> NTSTATUS {
    // SAFETY of the types: the kernel exports a pointer to each of them, and
    // wants to know where that pointer is.
    let watch = |kind: *const POBJECT_TYPE| OB_OPERATION_REGISTRATION {
        ObjectType: kind.cast_mut(),
        Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
        PreOperation: Some(on_handle),
        PostOperation: None,
    };
    let mut watched = [watch(&raw const PsProcessType), watch(&raw const PsThreadType)];
    let registration = OB_CALLBACK_REGISTRATION {
        Version: OB_FLT_REGISTRATION_VERSION as u16,
        OperationRegistrationCount: watched.len() as u16,
        Altitude: text(PLACE),
        RegistrationContext: null_mut(),
        OperationRegistration: watched.as_mut_ptr(),
    };
    let mut handle = null_mut();
    let status = ObRegisterCallbacks(&registration, &mut handle);
    if status >= 0 {
        REGISTERED.store(handle, SeqCst);
    }
    status
}

pub unsafe fn end() {
    let handle = REGISTERED.swap(null_mut(), SeqCst);
    if !handle.is_null() {
        ObUnRegisterCallbacks(handle);
    }
}

unsafe extern "system" fn on_handle(_: *const c_void, about: *mut OB_PRE_OPERATION_INFORMATION) -> i32 {
    /// The only answer there is.
    const GO_ON: i32 = 0;
    let guarded = process();
    let about = &mut *about;
    let from_kernel = about.Anonymous.Flags & 1 != 0;
    if guarded == 0 || from_kernel || PsGetCurrentProcessId() as usize == guarded {
        return GO_ON;
    }
    let is_process = about.ObjectType == PsProcessType;
    let owner = if is_process { PsGetProcessId(about.Object as _) } else { PsGetThreadProcessId(about.Object as _) };
    if owner as usize != guarded {
        return GO_ON;
    }
    let rights = if is_process { PROCESS_RIGHTS } else { THREAD_RIGHTS };
    let granted = if about.Operation == OB_OPERATION_HANDLE_CREATE {
        &mut (*about.Parameters).CreateHandleInformation.DesiredAccess
    } else {
        &mut (*about.Parameters).DuplicateHandleInformation.DesiredAccess
    };
    if *granted & rights != 0 {
        *granted &= !rights;
        FENDED.fetch_add(1, SeqCst);
    }
    GO_ON
}
