//! PIDboss in the Windows kernel. It does two things that no ordinary program
//! can do:
//!
//! - It keeps blocked programs from starting. A program is known by its size
//!   and SHA-256, so renaming or moving its file does not help.
//! - It keeps other programs from ending or changing the sensor.
//!
//! It decides nothing by itself: without orders from the sensor, it does
//! nothing. When it cannot tell whether a program is blocked, the program
//! starts. A mistake in here stops the whole PC, so it stays small, takes no
//! orders from anything but a system service, and allocates in one place only.

#![no_std]
#![no_main]

mod guard;
mod layout;
mod programs;
mod sys;

use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicPtr, Ordering::SeqCst};
use layout::{Request, Status};
use sys::*;

const DEVICE: &[u16] = &wide::<15>(br"\Device\PIDboss");
const LINK: &[u16] = &wide::<19>(br"\DosDevices\PIDboss");
/// Only the system account has this right. Administrators do not.
const ACT_AS_SYSTEM: LUID = LUID { LowPart: 7, HighPart: 0 };

static DRIVER: AtomicPtr<DRIVER_OBJECT> = AtomicPtr::new(null_mut());

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: stops the PC. Going on after a broken promise would be worse.
    unsafe { KeBugCheckEx(0x5049_4442, 0, 0, 0, 0) };
    loop {}
}

/// Windows calls this when it loads the driver.
///
/// # Safety
/// `driver` is valid, as Windows promises.
#[no_mangle]
pub unsafe extern "system" fn DriverEntry(driver: *mut DRIVER_OBJECT, _: *const UNICODE_STRING) -> NTSTATUS {
    if !Files::find() {
        return STATUS_PROCEDURE_NOT_FOUND;
    }
    let (name, link) = (text(DEVICE), text(LINK));
    let mut device: *mut DEVICE_OBJECT = null_mut();
    let status = IoCreateDevice(
        driver, 0, &name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, false, &mut device,
    );
    if status < 0 {
        return status;
    }
    let status = begin(&name, &link);
    if status < 0 {
        IoDeleteSymbolicLink(&link);
        IoDeleteDevice(device);
        return status;
    }
    DRIVER.store(driver, SeqCst);
    (*driver).MajorFunction[IRP_MJ_CREATE as usize] = Some(on_open);
    (*driver).MajorFunction[IRP_MJ_CLOSE as usize] = Some(on_close);
    (*driver).MajorFunction[IRP_MJ_DEVICE_CONTROL as usize] = Some(on_request);
    allow_unloading(true);
    STATUS_SUCCESS
}

unsafe fn begin(name: &UNICODE_STRING, link: &UNICODE_STRING) -> NTSTATUS {
    let status = IoCreateSymbolicLink(link, name);
    if status < 0 {
        return status;
    }
    let status = guard::begin();
    if status < 0 {
        return status;
    }
    let status = PsSetCreateProcessNotifyRoutineEx(Some(programs::on_process), false);
    if status < 0 {
        guard::end();
    }
    status
}

/// While the sensor is guarded, Windows refuses to unload the driver. Unloading
/// it would otherwise be the easy way around the guard.
pub fn allow_unloading(allow: bool) {
    let driver = DRIVER.load(SeqCst);
    if !driver.is_null() {
        // SAFETY: the object lives as long as we are loaded.
        unsafe { (*driver).DriverUnload = if allow { Some(on_unload) } else { None } };
    }
}

unsafe extern "system" fn on_unload(driver: *const DRIVER_OBJECT) {
    // Both wait until no call into us is left.
    PsSetCreateProcessNotifyRoutineEx(Some(programs::on_process), true);
    guard::end();
    IoDeleteSymbolicLink(&text(LINK));
    IoDeleteDevice((*driver).DeviceObject);
}

unsafe fn finish(irp: *mut IRP, status: NTSTATUS, length: usize) -> NTSTATUS {
    (*irp).IoStatus.Anonymous.Status = status;
    (*irp).IoStatus.Information = length;
    IofCompleteRequest(irp, 0);
    status
}

unsafe extern "system" fn on_open(_: *const DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    let allowed = SeSinglePrivilegeCheck(ACT_AS_SYSTEM, USER_MODE);
    finish(irp, if allowed { STATUS_SUCCESS } else { STATUS_ACCESS_DENIED }, 0)
}

unsafe extern "system" fn on_close(_: *const DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    finish(irp, STATUS_SUCCESS, 0)
}

unsafe extern "system" fn on_request(_: *const DEVICE_OBJECT, irp: *mut IRP) -> NTSTATUS {
    let request = Request::of(irp);
    let buffer: *mut c_void = (*irp).AssociatedIrp.SystemBuffer;
    // Windows has copied the caller's data into this buffer of its own, which
    // is as long as the longer of the two lengths.
    let input: &[u8] = if buffer.is_null() {
        &[]
    } else {
        core::slice::from_raw_parts(buffer.cast(), request.input)
    };
    match request.code {
        layout::STATUS => {
            if buffer.is_null() || request.output < size_of::<Status>() {
                return finish(irp, STATUS_BUFFER_TOO_SMALL, 0);
            }
            let status = Status {
                version: layout::VERSION,
                programs: programs::count(),
                guarded: guard::process() as u32,
                spare: 0,
                refused: programs::refused(),
                fended: guard::fended(),
            };
            buffer.cast::<Status>().write_unaligned(status);
            finish(irp, STATUS_SUCCESS, size_of::<Status>())
        }
        _ if !guard::may_order() => finish(irp, STATUS_ACCESS_DENIED, 0),
        layout::BLOCK => {
            let status = if programs::replace(input) { STATUS_SUCCESS } else { STATUS_INVALID_PARAMETER };
            finish(irp, status, 0)
        }
        layout::GUARD => {
            let done = guard::set(input.first() == Some(&1));
            finish(irp, if done { STATUS_SUCCESS } else { STATUS_ACCESS_DENIED }, 0)
        }
        _ => finish(irp, STATUS_INVALID_DEVICE_REQUEST, 0),
    }
}
