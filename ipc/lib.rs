#![no_std]
//! Pure-software Android/MIUI IPC & shared-memory subsystem (`rusnux-ipc`):
//! - Binder / HwBinder / VndBinder (`binderfs`)
//! - `ashmem` (`/dev/ashmem`)
//! - Shared ioctl encoding helpers

#[path = "../drivers/android/ashmem.rs"]
pub mod ashmem;
#[path = "../drivers/android/binder.rs"]
pub mod binder;
pub mod ioctl;

pub use ashmem::{
    selftest_ashmem, AshmemError, AshmemIoctlArg, AshmemPin, AshmemRegion, AshmemTable,
};
pub use binder::{
    selftest_binder, BinderContext, BinderDomain, BinderError, BinderNode, BinderProcState,
    BinderRef, BinderReturnEvent, BinderTransaction, BinderTransactionData, BinderVersion,
    BinderWriteRead, FlatBinderObject, RingBuf, BINDER_CURRENT_PROTOCOL_VERSION,
};
