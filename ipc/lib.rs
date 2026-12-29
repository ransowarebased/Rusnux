#![no_std]
//! Pure-software IPC & shared-memory subsystem (`rusnux-ipc`):
//! - Binder / HwBinder / VndBinder (`binderfs`)
//! - `ashmem` (`/dev/ashmem`)
//! - Shared ioctl encoding helpers

#[cfg(feature = "alloc")]
extern crate alloc;

#[path = "../drivers/android/ashmem.rs"]
pub mod ashmem;
#[path = "../drivers/android/binder/mod.rs"]
pub mod binder;
pub mod ioctl;

pub use ashmem::{
    selftest_ashmem, AshmemError, AshmemIoctlArg, AshmemPin, AshmemRegion, AshmemTable,
    ASHMEM_PAGE_MASK, ASHMEM_PAGE_SIZE,
};
#[cfg(feature = "alloc")]
pub use ashmem::{AshmemEntry, AshmemRuntimeTable};
pub use binder::{
    format_context_summary, selftest_binder, Allocation, BinderContext, BinderDomain, BinderError,
    BinderNode, BinderProcState, BinderRef, BinderReturnEvent, BinderStats, BinderThread,
    BinderTransaction, BinderTransactionData, BinderTransactionDataSg, BinderTransactionStack,
    BinderVersion, BinderWriteRead, BinderfsDevice, BinderfsTable, DeathNotification,
    DeferredCloseEntry, DeferredCloseQueue, FlatBinderObject, FreeRange, FreezeState, LooperState,
    PageRangeTracker, RangeAlloc, RefTable, RingBuf, TxnStackEntry, BINDER_CURRENT_PROTOCOL_VERSION,
};
