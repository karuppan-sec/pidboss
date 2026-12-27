//! What the sensor and the driver tell each other, and where Windows puts
//! things. The sensor's side is `src/respond/kernel.rs`; change both together.

use crate::sys::*;
use core::mem::offset_of;

/// Raised with every change here, so that neither talks to a stranger.
pub const VERSION: u32 = 1;

const fn code(number: u32) -> u32 {
    // Device type "unknown", data copied by Windows, any kind of access.
    0x22 << 16 | (0x800 + number) << 2
}

pub const STATUS: u32 = code(0);
/// All blocked programs, in place of the earlier ones.
pub const BLOCK: u32 = code(1);
/// 1 to guard the calling process, 0 to end that.
pub const GUARD: u32 = code(2);

#[repr(C)]
pub struct Status {
    pub version: u32,
    pub programs: u32,
    pub guarded: u32,
    pub spare: u32,
    /// Program starts refused since the driver was loaded.
    pub refused: u64,
    /// Attempts to get hold of the sensor that were cut down.
    pub fended: u64,
}

/// A blocked program: its size and SHA-256.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Program {
    pub size: u64,
    pub sha256: [u8; 32],
}

pub struct Request {
    pub code: u32,
    pub input: usize,
    pub output: usize,
}

impl Request {
    /// Read by position: in this part, the structure of `windows-sys` lacks
    /// the gaps that 64-bit Windows leaves between the numbers.
    ///
    /// # Safety
    /// `irp` is a device control request that is ours to complete.
    pub unsafe fn of(irp: *mut IRP) -> Request {
        let stack: *const u8 = (*irp).Tail.Overlay.Anonymous2.Anonymous.CurrentStackLocation.cast();
        let number = |at: usize| stack.add(at).cast::<u32>().read();
        Request { output: number(0x08) as usize, input: number(0x10) as usize, code: number(0x18) }
    }
}

// Positions on 64-bit Windows. A wrong one would crash the PC, so it must not
// even compile.
const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(offset_of!(IRP, AssociatedIrp) == 0x18);
    assert!(offset_of!(IRP, IoStatus) == 0x30);
    assert!(offset_of!(IRP, Tail) == 0x78);
    assert!(offset_of!(IRP_3_0, Anonymous2) == 0x30);
    assert!(offset_of!(IRP_3_0_1, Anonymous) == 0x10);
    assert!(offset_of!(DRIVER_OBJECT, DeviceObject) == 0x08);
    assert!(offset_of!(DRIVER_OBJECT, DriverUnload) == 0x68);
    assert!(offset_of!(DRIVER_OBJECT, MajorFunction) == 0x70);
    assert!(offset_of!(PS_CREATE_NOTIFY_INFO, FileObject) == 0x28);
    assert!(offset_of!(PS_CREATE_NOTIFY_INFO, CreationStatus) == 0x40);
    assert!(offset_of!(OB_PRE_OPERATION_INFORMATION, Object) == 0x08);
    assert!(offset_of!(OB_PRE_OPERATION_INFORMATION, Parameters) == 0x20);
    assert!(offset_of!(OB_OPERATION_REGISTRATION, PreOperation) == 0x10);
    assert!(offset_of!(OB_CALLBACK_REGISTRATION, Altitude) == 0x08);
    assert!(offset_of!(OB_CALLBACK_REGISTRATION, OperationRegistration) == 0x20);
    assert!(size_of::<Program>() == 40 && size_of::<Status>() == 32);
};
