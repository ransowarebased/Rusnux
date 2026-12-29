//! Common Binder domain definitions, constants, and wire serialization helpers.

use super::abi::{BinderFdObject, BinderTransactionData, FlatBinderObject};
use super::error::BinderError;

/// Hardware page size used by the Binder `mmap` page tracker (4 KiB).
pub const PAGE_SIZE: usize = 4096;
/// Required byte alignment for Binder arena allocations.
pub const BINDER_ALLOC_ALIGN: usize = 8;

/// Maximum number of concurrent processes registered in one [`super::BinderContext`].
pub const MAX_BINDER_PROCS: usize = 8;
/// Maximum number of Binder nodes tracked in one [`super::BinderContext`].
pub const MAX_BINDER_NODES: usize = 32;
/// Maximum number of client handle references tracked in one [`super::BinderContext`].
pub const MAX_BINDER_REFS: usize = 32;
/// Capacity of the context's transaction log ring buffer.
pub const MAX_BINDER_TXNS: usize = 16;
/// Maximum queued `BR_*` return events per process inbox.
pub const MAX_PROC_INBOX: usize = 8;
/// Maximum nested synchronous callers waiting for a reply from one server process.
pub const MAX_PROC_WAITERS: usize = 4;
/// Maximum tracked worker threads per process.
pub const MAX_PROC_THREADS: usize = 4;
/// Maximum queued `BR_*` return events per thread inbox.
pub const MAX_THREAD_INBOX: usize = 2;
/// Maximum active buffer allocations tracked per process.
pub const MAX_PROC_ALLOCS: usize = 12;
/// Maximum disjoint free ranges tracked in a process's range allocator.
pub const MAX_FREE_RANGES: usize = 16;
/// Maximum queued deferred FD closes per process.
pub const MAX_DEFERRED_CLOSES: usize = 8;
/// Maximum death notification subscribers stored per node.
pub const MAX_NODE_DEATH_SUBS: usize = 4;
/// Maximum translated Binder objects supported in a batch helper.
pub const MAX_TRANSLATED_OBJS: usize = 8;
/// Default capacity of [`super::BinderfsTable`].
pub const MAX_BINDERFS_INSTANCES: usize = 16;
/// Maximum number of `PAGE_SIZE` pages tracked per process arena (1 MiB).
pub const MAX_TRACKED_PAGES: usize = 256;
/// Maximum nested synchronous calls tracked on one thread's transaction stack.
pub const MAX_THREAD_TXN_STACK: usize = 4;

/// Binder IPC domain corresponding to `/dev/binderfs/*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinderDomain {
    /// Framework IPC domain (`/dev/binder`).
    Binder,
    /// HIDL/hardware-service IPC domain (`/dev/hwbinder`).
    HwBinder,
    /// Vendor-to-vendor IPC domain (`/dev/vndbinder`).
    VndBinder,
}

impl BinderDomain {
    /// Returns the legacy `/dev/*` device path for this domain.
    pub const fn device_path(self) -> &'static str {
        match self {
            Self::Binder => "/dev/binder",
            Self::HwBinder => "/dev/hwbinder",
            Self::VndBinder => "/dev/vndbinder",
        }
    }

    /// Returns the node name created under `binderfs` for this domain.
    pub const fn binderfs_name(self) -> &'static str {
        match self {
            Self::Binder => "binder",
            Self::HwBinder => "hwbinder",
            Self::VndBinder => "vndbinder",
        }
    }
}

/// Queued Binder transaction descriptor.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderTransaction {
    /// Monotonic kernel-assigned transaction identifier.
    pub txn_id: u64,
    /// Sending process ID.
    pub from_pid: i32,
    /// Receiving process ID.
    pub to_pid: i32,
    /// `true` for a `BC_REPLY` delivery, `false` for a `BC_TRANSACTION`.
    pub is_reply: bool,
    /// `true` when `TF_ONE_WAY` was set on the transaction.
    pub is_oneway: bool,
    /// Wire-format transaction payload metadata.
    pub data: BinderTransactionData,
}

/// Return event queued in a process's or thread's inbox for `BINDER_WRITE_READ` read phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinderReturnEvent {
    /// Encodes `BR_NOOP`.
    Noop,
    /// Encodes `BR_TRANSACTION_COMPLETE`.
    TransactionComplete,
    /// Encodes `BR_DEAD_REPLY`.
    DeadReply,
    /// Encodes `BR_FAILED_REPLY`.
    FailedReply,
    /// Encodes `BR_FROZEN_REPLY`.
    FrozenReply,
    /// Encodes `BR_TRANSACTION` with its metadata payload.
    Transaction(BinderTransactionData),
    /// Encodes `BR_REPLY` with its metadata payload.
    Reply(BinderTransactionData),
    /// Encodes `BR_DEAD_BINDER` with the subscriber's cookie.
    DeadBinder(u64),
    /// Encodes `BR_CLEAR_DEATH_NOTIFICATION_DONE` with the subscriber's cookie.
    ClearDeathDone(u64),
}

/// Rounds `value` up to the next multiple of power-of-two `align`.
#[inline]
pub(super) const fn align_up_usize(value: usize, align: usize) -> Option<usize> {
    let mask = align - 1;
    match value.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Reads a little-endian `u32` from `buf[*pos..*pos + 4]` and advances `*pos`.
pub(super) fn read_u32_checked(buf: &[u8], pos: &mut usize) -> Result<u32, BinderError> {
    let end = pos.checked_add(4).ok_or(BinderError::BufferTooSmall)?;
    if end > buf.len() {
        return Err(BinderError::BufferTooSmall);
    }
    let val = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos = end;
    Ok(val)
}

/// Reads a little-endian `u64` from `buf[*pos..*pos + 8]` and advances `*pos`.
pub(super) fn read_u64_checked(buf: &[u8], pos: &mut usize) -> Result<u64, BinderError> {
    let end = pos.checked_add(8).ok_or(BinderError::BufferTooSmall)?;
    if end > buf.len() {
        return Err(BinderError::BufferTooSmall);
    }
    let val = u64::from_le_bytes([
        buf[*pos],
        buf[*pos + 1],
        buf[*pos + 2],
        buf[*pos + 3],
        buf[*pos + 4],
        buf[*pos + 5],
        buf[*pos + 6],
        buf[*pos + 7],
    ]);
    *pos = end;
    Ok(val)
}

/// Decodes a `Copy` `#[repr(C)]` plain-old-data wire struct from little-endian bytes.
pub(super) fn read_unaligned_le<T: Copy>(src: &[u8]) -> T {
    debug_assert!(src.len() == core::mem::size_of::<T>());
    // SAFETY: Internal callers pass a slice of length `size_of::<T>()` and plain-old-data
    // `#[repr(C)]` ABI integer structs (`BinderTransactionData`, `BinderTransactionDataSg`,
    // `BinderHandleCookie`) for which every bit pattern is valid. Native-endian layout matches
    // little-endian on AArch64.
    unsafe { core::ptr::read_unaligned(src.as_ptr().cast::<T>()) }
}

/// Encodes a [`BinderTransactionData`] struct into a 64-byte little-endian slice.
pub(super) fn write_txn_data_le(val: &BinderTransactionData, dst: &mut [u8]) {
    debug_assert!(dst.len() == core::mem::size_of::<BinderTransactionData>());
    dst[0..8].copy_from_slice(&val.target.to_le_bytes());
    dst[8..16].copy_from_slice(&val.cookie.to_le_bytes());
    dst[16..20].copy_from_slice(&val.code.to_le_bytes());
    dst[20..24].copy_from_slice(&val.flags.to_le_bytes());
    dst[24..28].copy_from_slice(&val.sender_pid.to_le_bytes());
    dst[28..32].copy_from_slice(&val.sender_euid.to_le_bytes());
    dst[32..40].copy_from_slice(&val.data_size.to_le_bytes());
    dst[40..48].copy_from_slice(&val.offsets_size.to_le_bytes());
    dst[48..56].copy_from_slice(&val.data_buffer.to_le_bytes());
    dst[56..64].copy_from_slice(&val.data_offsets.to_le_bytes());
}

/// Encodes a [`FlatBinderObject`] struct into a 24-byte little-endian slice.
pub(super) fn write_flat_obj_le(val: &FlatBinderObject, dst: &mut [u8]) {
    debug_assert!(dst.len() == core::mem::size_of::<FlatBinderObject>());
    dst[0..4].copy_from_slice(&val.hdr.obj_type.to_le_bytes());
    dst[4..8].copy_from_slice(&val.flags.to_le_bytes());
    dst[8..16].copy_from_slice(&val.binder_or_handle.to_le_bytes());
    dst[16..24].copy_from_slice(&val.cookie.to_le_bytes());
}

/// Encodes a [`BinderFdObject`] struct into a 24-byte little-endian slice.
pub(super) fn write_fd_obj_le(val: &BinderFdObject, dst: &mut [u8]) {
    debug_assert!(dst.len() == core::mem::size_of::<BinderFdObject>());
    dst[0..4].copy_from_slice(&val.hdr.obj_type.to_le_bytes());
    dst[4..8].copy_from_slice(&val.pad_flags.to_le_bytes());
    dst[8..12].copy_from_slice(&val.fd.to_le_bytes());
    dst[12..16].copy_from_slice(&val.pad_binder.to_le_bytes());
    dst[16..24].copy_from_slice(&val.cookie.to_le_bytes());
}
