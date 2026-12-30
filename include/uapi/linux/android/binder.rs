//! Android Binder wire types and ioctl numbers.

use crate::asm_generic::ioctl::{io, ior, iow, iowr};

/// ioctl magic byte for Binder devices (`'b'`).
pub const BINDER_IOC_MAGIC: u8 = b'b';
/// Android Binder protocol version supported by this kernel (`8`).
pub const BINDER_CURRENT_PROTOCOL_VERSION: i32 = 8;

/// `BINDER_WRITE_READ` ioctl command.
pub const BINDER_WRITE_READ: u32 = iowr::<BinderWriteRead>(BINDER_IOC_MAGIC, 1);
/// Configures the idle timeout for Binder worker threads (`BINDER_SET_IDLE_TIMEOUT`).
pub const BINDER_SET_IDLE_TIMEOUT: u32 = iow::<i64>(BINDER_IOC_MAGIC, 3);
/// Limits the maximum number of kernel-requested looper threads (`BINDER_SET_MAX_THREADS`).
pub const BINDER_SET_MAX_THREADS: u32 = iow::<u32>(BINDER_IOC_MAGIC, 5);
/// Registers the calling process as the domain's context manager (`BINDER_SET_CONTEXT_MGR`).
pub const BINDER_SET_CONTEXT_MGR: u32 = iow::<i32>(BINDER_IOC_MAGIC, 7);
/// Tears down per-thread Binder state when a thread exits (`BINDER_THREAD_EXIT`).
pub const BINDER_THREAD_EXIT: u32 = iow::<i32>(BINDER_IOC_MAGIC, 8);
/// Queries the kernel Binder protocol version (`BINDER_VERSION`).
pub const BINDER_VERSION: u32 = iowr::<BinderVersion>(BINDER_IOC_MAGIC, 9);
/// Retrieves debug reference state for a local Binder node (`BINDER_GET_NODE_DEBUG_INFO`).
pub const BINDER_GET_NODE_DEBUG_INFO: u32 = iowr::<BinderNodeDebugInfo>(BINDER_IOC_MAGIC, 11);
/// Retrieves strong/weak reference counts for a handle (`BINDER_GET_NODE_INFO_FOR_REF`).
pub const BINDER_GET_NODE_INFO_FOR_REF: u32 = iowr::<BinderNodeInfoForRef>(BINDER_IOC_MAGIC, 12);
/// Registers the context manager with explicit [`FlatBinderObject`] flags (`BINDER_SET_CONTEXT_MGR_EXT`).
pub const BINDER_SET_CONTEXT_MGR_EXT: u32 = iow::<FlatBinderObject>(BINDER_IOC_MAGIC, 13);
/// Freezes or thaws incoming Binder transactions for a target PID (`BINDER_FREEZE`).
pub const BINDER_FREEZE: u32 = iow::<BinderFreezeInfo>(BINDER_IOC_MAGIC, 14);
/// Queries pending transaction flags for a frozen process (`BINDER_GET_FROZEN_INFO`).
pub const BINDER_GET_FROZEN_INFO: u32 = iowr::<BinderFrozenStatusInfo>(BINDER_IOC_MAGIC, 15);
/// Enables or disables one-way transaction spam detection (`BINDER_ENABLE_ONEWAY_SPAM_DETECTION`).
pub const BINDER_ENABLE_ONEWAY_SPAM_DETECTION: u32 = iow::<u32>(BINDER_IOC_MAGIC, 16);
/// Dynamically allocates a new binder device node inside `binderfs` (`BINDER_CTL_ADD`).
pub const BINDER_CTL_ADD: u32 = iowr::<BinderfsDevice>(BINDER_IOC_MAGIC, 1);

/// Maximum name length (excluding trailing NUL) for a `binderfs` device node.
pub const BINDERFS_MAX_NAME: usize = 255;

/// Flag on [`BinderBufferObject::flags`] indicating that `parent` and `parent_offset` are valid.
pub const BINDER_BUFFER_FLAG_HAS_PARENT: u32 = 0x01;

/// Binder object type identifiers (`B_PACK_CHARS`).
pub const fn pack_chars(c1: u8, c2: u8, c3: u8, c4: u8) -> u32 {
    ((c1 as u32) << 24) | ((c2 as u32) << 16) | ((c3 as u32) << 8) | (c4 as u32)
}

/// Strong local Binder object (`BINDER_TYPE_BINDER`).
pub const BINDER_TYPE_BINDER: u32 = pack_chars(b's', b'b', b'*', 0x85);
/// Weak local Binder object (`BINDER_TYPE_WEAK_BINDER`).
pub const BINDER_TYPE_WEAK_BINDER: u32 = pack_chars(b'w', b'b', b'*', 0x85);
/// Strong remote Binder handle (`BINDER_TYPE_HANDLE`).
pub const BINDER_TYPE_HANDLE: u32 = pack_chars(b's', b'h', b'*', 0x85);
/// Weak remote Binder handle (`BINDER_TYPE_WEAK_HANDLE`).
pub const BINDER_TYPE_WEAK_HANDLE: u32 = pack_chars(b'w', b'h', b'*', 0x85);
/// Transferred file descriptor object (`BINDER_TYPE_FD`).
pub const BINDER_TYPE_FD: u32 = pack_chars(b'f', b'd', b'*', 0x85);
/// Array of file descriptors embedded in a parent buffer (`BINDER_TYPE_FDA`).
pub const BINDER_TYPE_FDA: u32 = pack_chars(b'f', b'd', b'a', 0x85);
/// Scatter-gather buffer pointer object (`BINDER_TYPE_PTR`).
pub const BINDER_TYPE_PTR: u32 = pack_chars(b'p', b't', b'*', 0x85);

/// Mask for the minimum thread priority field in [`FlatBinderObject::flags`].
pub const FLAT_BINDER_FLAG_PRIORITY_MASK: u32 = 0xff;
/// Indicates that the target node accepts transferred file descriptors.
pub const FLAT_BINDER_FLAG_ACCEPTS_FDS: u32 = 0x100;
/// Requests delivery of the caller's security context string with transactions.
pub const FLAT_BINDER_FLAG_TXN_SECURITY_CTX: u32 = 0x1000;

/// Asynchronous one-way transaction; no reply is expected (`TF_ONE_WAY`).
pub const TF_ONE_WAY: u32 = 0x01;
/// Transaction targets the root object (`TF_ROOT_OBJECT`).
pub const TF_ROOT_OBJECT: u32 = 0x04;
/// Payload carries a single 32-bit status code (`TF_STATUS_CODE`).
pub const TF_STATUS_CODE: u32 = 0x08;
/// Allows file descriptors to be included in the transaction (`TF_ACCEPT_FDS`).
pub const TF_ACCEPT_FDS: u32 = 0x10;
/// Requests that the transaction buffer be zeroed when freed (`TF_CLEAR_BUF`).
pub const TF_CLEAR_BUF: u32 = 0x20;

/// Submits a synchronous or one-way transaction (`BC_TRANSACTION`).
pub const BC_TRANSACTION: u32 = iow::<BinderTransactionData>(b'c', 0);
/// Sends a reply to the most recent pending synchronous transaction (`BC_REPLY`).
pub const BC_REPLY: u32 = iow::<BinderTransactionData>(b'c', 1);
/// Reports the result of a `BR_ATTEMPT_ACQUIRE` request (`BC_ACQUIRE_RESULT`).
pub const BC_ACQUIRE_RESULT: u32 = iow::<i32>(b'c', 2);
/// Releases a kernel-mapped transaction receive buffer (`BC_FREE_BUFFER`).
pub const BC_FREE_BUFFER: u32 = iow::<u64>(b'c', 3);
/// Increments the weak reference count of a remote handle (`BC_INCREFS`).
pub const BC_INCREFS: u32 = iow::<u32>(b'c', 4);
/// Increments the strong reference count of a remote handle (`BC_ACQUIRE`).
pub const BC_ACQUIRE: u32 = iow::<u32>(b'c', 5);
/// Decrements the strong reference count of a remote handle (`BC_RELEASE`).
pub const BC_RELEASE: u32 = iow::<u32>(b'c', 6);
/// Decrements the weak reference count of a remote handle (`BC_DECREFS`).
pub const BC_DECREFS: u32 = iow::<u32>(b'c', 7);
/// Acknowledges completion of a `BR_INCREFS` notification (`BC_INCREFS_DONE`).
pub const BC_INCREFS_DONE: u32 = iow::<BinderPtrCookie>(b'c', 8);
/// Acknowledges completion of a `BR_ACQUIRE` notification (`BC_ACQUIRE_DONE`).
pub const BC_ACQUIRE_DONE: u32 = iow::<BinderPtrCookie>(b'c', 9);
/// Attempts to acquire a strong reference at a given priority (`BC_ATTEMPT_ACQUIRE`).
pub const BC_ATTEMPT_ACQUIRE: u32 = iow::<BinderPriDesc>(b'c', 10);
/// Registers a kernel-spawned worker thread as a Binder looper (`BC_REGISTER_LOOPER`).
pub const BC_REGISTER_LOOPER: u32 = io(b'c', 11);
/// Marks an application-created thread as a Binder looper (`BC_ENTER_LOOPER`).
pub const BC_ENTER_LOOPER: u32 = io(b'c', 12);
/// Unregisters the calling thread from the Binder looper pool (`BC_EXIT_LOOPER`).
pub const BC_EXIT_LOOPER: u32 = io(b'c', 13);
/// Subscribes to death notification for a remote handle (`BC_REQUEST_DEATH_NOTIFICATION`).
pub const BC_REQUEST_DEATH_NOTIFICATION: u32 = iow::<BinderHandleCookie>(b'c', 14);
/// Cancels a death notification subscription (`BC_CLEAR_DEATH_NOTIFICATION`).
pub const BC_CLEAR_DEATH_NOTIFICATION: u32 = iow::<BinderHandleCookie>(b'c', 15);
/// Acknowledges handling of a `BR_DEAD_BINDER` event (`BC_DEAD_BINDER_DONE`).
pub const BC_DEAD_BINDER_DONE: u32 = iow::<u64>(b'c', 16);
/// Submits a scatter-gather transaction (`BC_TRANSACTION_SG`).
pub const BC_TRANSACTION_SG: u32 = iow::<BinderTransactionDataSg>(b'c', 17);
/// Sends a scatter-gather reply (`BC_REPLY_SG`).
pub const BC_REPLY_SG: u32 = iow::<BinderTransactionDataSg>(b'c', 18);

/// Reports a Binder protocol error code (`BR_ERROR`).
pub const BR_ERROR: u32 = ior::<i32>(b'r', 0);
/// Generic success acknowledgement (`BR_OK`).
pub const BR_OK: u32 = io(b'r', 1);
/// Delivers an incoming transaction to a server thread (`BR_TRANSACTION`).
pub const BR_TRANSACTION: u32 = ior::<BinderTransactionData>(b'r', 2);
/// Delivers a reply to a waiting client thread (`BR_REPLY`).
pub const BR_REPLY: u32 = ior::<BinderTransactionData>(b'r', 3);
/// Delivers the result of a `BC_ATTEMPT_ACQUIRE` command (`BR_ACQUIRE_RESULT`).
pub const BR_ACQUIRE_RESULT: u32 = ior::<i32>(b'r', 4);
/// Target node or process died before handling the transaction (`BR_DEAD_REPLY`).
pub const BR_DEAD_REPLY: u32 = io(b'r', 5);
/// Confirms a submitted transaction or reply was queued (`BR_TRANSACTION_COMPLETE`).
pub const BR_TRANSACTION_COMPLETE: u32 = io(b'r', 6);
/// Requests that userspace increment a local node's weak reference count (`BR_INCREFS`).
pub const BR_INCREFS: u32 = ior::<BinderPtrCookie>(b'r', 7);
/// Requests that userspace increment a local node's strong reference count (`BR_ACQUIRE`).
pub const BR_ACQUIRE: u32 = ior::<BinderPtrCookie>(b'r', 8);
/// Requests that userspace decrement a local node's strong reference count (`BR_RELEASE`).
pub const BR_RELEASE: u32 = ior::<BinderPtrCookie>(b'r', 9);
/// Requests that userspace decrement a local node's weak reference count (`BR_DECREFS`).
pub const BR_DECREFS: u32 = ior::<BinderPtrCookie>(b'r', 10);
/// Requests a priority-qualified strong reference acquire on a local node (`BR_ATTEMPT_ACQUIRE`).
pub const BR_ATTEMPT_ACQUIRE: u32 = ior::<BinderPriPtrCookie>(b'r', 11);
/// No-operation return command (`BR_NOOP`).
pub const BR_NOOP: u32 = io(b'r', 12);
/// Requests that the process spawn an additional looper thread (`BR_SPAWN_LOOPER`).
pub const BR_SPAWN_LOOPER: u32 = io(b'r', 13);
/// Signals that the looper thread should exit (`BR_FINISHED`).
pub const BR_FINISHED: u32 = io(b'r', 14);
/// Delivers a death notification cookie for a vanished remote node (`BR_DEAD_BINDER`).
pub const BR_DEAD_BINDER: u32 = ior::<u64>(b'r', 15);
/// Confirms completion of `BC_CLEAR_DEATH_NOTIFICATION` (`BR_CLEAR_DEATH_NOTIFICATION_DONE`).
pub const BR_CLEAR_DEATH_NOTIFICATION_DONE: u32 = ior::<u64>(b'r', 16);
/// Transaction or reply could not be delivered due to failure (`BR_FAILED_REPLY`).
pub const BR_FAILED_REPLY: u32 = io(b'r', 17);
/// Delivers an incoming transaction together with a security context pointer (`BR_TRANSACTION_SEC_CTX`).
pub const BR_TRANSACTION_SEC_CTX: u32 = ior::<BinderTransactionDataSecctx>(b'r', 18);
/// Reports that a synchronous transaction targeted a frozen process (`BR_FROZEN_REPLY`).
pub const BR_FROZEN_REPLY: u32 = io(b'r', 19);
/// Warns that one-way transactions are accumulating rapidly on the target node (`BR_ONEWAY_SPAM_SUSPECT`).
pub const BR_ONEWAY_SPAM_SUSPECT: u32 = io(b'r', 20);

/// ABI-exact `struct binder_version`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinderVersion {
    /// Protocol version number returned by `BINDER_VERSION`.
    pub protocol_version: i32,
}

impl Default for BinderVersion {
    fn default() -> Self {
        Self {
            protocol_version: BINDER_CURRENT_PROTOCOL_VERSION,
        }
    }
}

/// ABI-exact `struct binder_write_read` (64-bit).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderWriteRead {
    /// Total bytes available in [`Self::write_buffer`].
    pub write_size: u64,
    /// Bytes consumed from [`Self::write_buffer`] by the kernel.
    pub write_consumed: u64,
    /// Userspace pointer to `BC_*` command stream bytes.
    pub write_buffer: u64,
    /// Total bytes available in [`Self::read_buffer`].
    pub read_size: u64,
    /// Bytes written into [`Self::read_buffer`] by the kernel.
    pub read_consumed: u64,
    /// Userspace pointer to `BR_*` return stream buffer.
    pub read_buffer: u64,
}

/// ABI-exact `struct binder_object_header`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderObjectHeader {
    /// Object type tag (`BINDER_TYPE_*`).
    pub obj_type: u32,
}

/// ABI-exact `struct flat_binder_object` (64-bit, `sizeof == 24`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlatBinderObject {
    /// Common object type header.
    pub hdr: BinderObjectHeader,
    /// Object flags (see `FLAT_BINDER_FLAG_*`).
    pub flags: u32,
    /// Union of `binder` (u64 pointer) or `handle` (u32).
    pub binder_or_handle: u64,
    /// Opaque userspace cookie associated with the local Binder node.
    pub cookie: u64,
}

/// ABI-exact `struct binder_fd_object`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderFdObject {
    /// Common object type header (`BINDER_TYPE_FD`).
    pub hdr: BinderObjectHeader,
    /// Padding or flags word matching the Linux ABI layout.
    pub pad_flags: u32,
    /// File descriptor number being transferred.
    pub fd: u32,
    /// Reserved padding matching the union with a 64-bit pointer.
    pub pad_binder: u32,
    /// Optional userspace cookie.
    pub cookie: u64,
}

/// ABI-exact `struct binder_fd_array_object`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderFdArrayObject {
    /// Common object type header (`BINDER_TYPE_FDA`).
    pub hdr: BinderObjectHeader,
    /// Alignment padding word.
    pub pad: u32,
    /// Number of file descriptors in the referenced array.
    pub num_fds: u64,
    /// Index of the parent [`BinderBufferObject`] in the offsets table.
    pub parent: u64,
    /// Byte offset of the FD array inside the parent buffer.
    pub parent_offset: u64,
}

/// ABI-exact `struct binder_buffer_object`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderBufferObject {
    /// Common object type header (`BINDER_TYPE_PTR`).
    pub hdr: BinderObjectHeader,
    /// Buffer object flags (`BINDER_BUFFER_FLAG_*`).
    pub flags: u32,
    /// Userspace pointer to the scatter-gather payload buffer.
    pub buffer: u64,
    /// Length of the buffer in bytes.
    pub length: u64,
    /// Index of the parent [`BinderBufferObject`] when patching nested pointers.
    pub parent: u64,
    /// Byte offset inside the parent buffer where the translated pointer is written.
    pub parent_offset: u64,
}

/// ABI-exact `struct binder_transaction_data` (64-bit, `sizeof == 64`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderTransactionData {
    /// Union of `target.handle` (u32) or `target.ptr` (u64).
    pub target: u64,
    /// Target node cookie populated for incoming transactions.
    pub cookie: u64,
    /// Application-defined transaction code.
    pub code: u32,
    /// Transaction flags (see `TF_*`).
    pub flags: u32,
    /// Sender process ID populated by the kernel.
    pub sender_pid: i32,
    /// Sender effective UID populated by the kernel.
    pub sender_euid: u32,
    /// Size of the parcel payload buffer in bytes.
    pub data_size: u64,
    /// Size of the object offsets array in bytes.
    pub offsets_size: u64,
    /// Union of `data.ptr.buffer` or inline `buf[8]`.
    pub data_buffer: u64,
    /// Userspace pointer to the array of object offsets within the parcel data.
    pub data_offsets: u64,
}

/// ABI-exact `struct binder_transaction_data_sg`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderTransactionDataSg {
    /// Base transaction metadata and buffer pointers.
    pub transaction_data: BinderTransactionData,
    /// Total extra bytes reserved for scatter-gather [`BinderBufferObject`] payloads.
    pub buffers_size: u64,
}

/// ABI-exact `struct binder_transaction_data_secctx`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderTransactionDataSecctx {
    /// Base transaction metadata and buffer pointers.
    pub transaction_data: BinderTransactionData,
    /// Pointer to the sender's NUL-terminated security context string.
    pub secctx: u64,
}

/// Pointer/cookie pair identifying a local Binder node (`struct binder_ptr_cookie`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderPtrCookie {
    /// Userspace node pointer (`binder_uintptr_t`).
    pub ptr: u64,
    /// Userspace node cookie (`binder_uintptr_t`).
    pub cookie: u64,
}

/// Priority and handle descriptor (`struct binder_pri_desc`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderPriDesc {
    /// Requested scheduling priority.
    pub priority: i32,
    /// Target Binder handle descriptor.
    pub desc: u32,
}

/// Priority, node pointer, and cookie (`struct binder_pri_ptr_cookie`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderPriPtrCookie {
    /// Requested scheduling priority.
    pub priority: i32,
    /// Userspace node pointer.
    pub ptr: u64,
    /// Userspace node cookie.
    pub cookie: u64,
}

/// Handle and death-notification cookie (`struct binder_handle_cookie`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderHandleCookie {
    /// Remote Binder handle descriptor.
    pub handle: u32,
    /// Opaque cookie echoed back in `BR_DEAD_BINDER` / `BR_CLEAR_DEATH_NOTIFICATION_DONE`.
    pub cookie: u64,
}

/// Debug reference status for a local Binder node (`struct binder_node_debug_info`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderNodeDebugInfo {
    /// Userspace node pointer.
    pub ptr: u64,
    /// Userspace node cookie.
    pub cookie: u64,
    /// Non-zero if the node currently holds a strong reference.
    pub has_strong_ref: u32,
    /// Non-zero if the node currently holds a weak reference.
    pub has_weak_ref: u32,
}

/// Reference count snapshot for a handle (`struct binder_node_info_for_ref`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderNodeInfoForRef {
    /// Handle descriptor queried by userspace.
    pub handle: u32,
    /// Strong reference count on the target node.
    pub strong_count: u32,
    /// Weak reference count on the target node.
    pub weak_count: u32,
    /// Reserved ABI field.
    pub reserved1: u32,
    /// Reserved ABI field.
    pub reserved2: u32,
    /// Reserved ABI field.
    pub reserved3: u32,
}

/// Parameters for `BINDER_FREEZE` (`struct binder_freeze_info`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderFreezeInfo {
    /// Target process ID to freeze or unfreeze.
    pub pid: u32,
    /// Non-zero to freeze, zero to unfreeze.
    pub enable: u32,
    /// Wait timeout in milliseconds for in-flight transactions to drain.
    pub timeout_ms: u32,
}

/// Frozen transaction status reported by `BINDER_GET_FROZEN_INFO` (`struct binder_frozen_status_info`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BinderFrozenStatusInfo {
    /// Queried target process ID.
    pub pid: u32,
    /// Non-zero if the process received synchronous transactions while frozen.
    pub sync_recv: u32,
    /// Non-zero if the process received asynchronous transactions while frozen.
    pub async_recv: u32,
}

/// ABI-exact `struct binderfs_device` used with [`BINDER_CTL_ADD`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinderfsDevice {
    /// NUL-terminated device node name (up to [`BINDERFS_MAX_NAME`] bytes plus NUL).
    pub name: [u8; BINDERFS_MAX_NAME + 1],
    /// Output major device number assigned by `binderfs`.
    pub major: u8,
    /// Output minor device number assigned by `binderfs`.
    pub minor: u8,
}

impl Default for BinderfsDevice {
    fn default() -> Self {
        Self {
            name: [0u8; BINDERFS_MAX_NAME + 1],
            major: 0,
            minor: 0,
        }
    }
}

// Compile-time ABI checks for AArch64 (64-bit) Binder structures.
const _: () = assert!(core::mem::size_of::<BinderVersion>() == 4);
const _: () = assert!(core::mem::size_of::<BinderWriteRead>() == 48);
const _: () = assert!(core::mem::size_of::<BinderObjectHeader>() == 4);
const _: () = assert!(core::mem::size_of::<FlatBinderObject>() == 24);
const _: () = assert!(core::mem::size_of::<BinderFdObject>() == 24);
const _: () = assert!(core::mem::size_of::<BinderFdArrayObject>() == 32);
const _: () = assert!(core::mem::size_of::<BinderBufferObject>() == 40);
const _: () = assert!(core::mem::size_of::<BinderTransactionData>() == 64);
const _: () = assert!(core::mem::size_of::<BinderTransactionDataSg>() == 72);
const _: () = assert!(core::mem::size_of::<BinderTransactionDataSecctx>() == 72);
const _: () = assert!(core::mem::size_of::<BinderPtrCookie>() == 16);
const _: () = assert!(core::mem::size_of::<BinderPriDesc>() == 8);
const _: () = assert!(core::mem::size_of::<BinderPriPtrCookie>() == 24);
const _: () = assert!(core::mem::size_of::<BinderHandleCookie>() == 16);
const _: () = assert!(core::mem::size_of::<BinderNodeDebugInfo>() == 24);
const _: () = assert!(core::mem::size_of::<BinderNodeInfoForRef>() == 24);
const _: () = assert!(core::mem::size_of::<BinderFreezeInfo>() == 12);
const _: () = assert!(core::mem::size_of::<BinderFrozenStatusInfo>() == 12);
const _: () = assert!(core::mem::size_of::<BinderfsDevice>() == 258);
