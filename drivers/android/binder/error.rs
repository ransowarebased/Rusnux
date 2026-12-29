//! Error types for the `no_std` Binder IPC subsystem.

/// Errors returned by [`super::BinderContext`] and helper module operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinderError {
    /// A context manager is already registered in this domain.
    AlreadyHasContextMgr,
    /// Handle `0` was referenced before a context manager was registered.
    NoContextMgr,
    /// Target process ID is not registered in this domain.
    ProcessNotFound,
    /// Process ID is already registered in this domain.
    ProcessAlreadyExists,
    /// Fixed-capacity process, node, reference, or allocator table is full.
    TableFull,
    /// Target inbox, reply-waiter stack, or transaction ring is full.
    QueueFull,
    /// Queue has no pending item to dequeue.
    QueueEmpty,
    /// Handle or object type could not be resolved for the calling process.
    InvalidHandle,
    /// Unrecognized `BC_*` command opcode in `BINDER_WRITE_READ`.
    InvalidCommand,
    /// Command stream ended before the expected payload bytes.
    BufferTooSmall,
    /// Referenced node ID does not exist in the domain table.
    NodeNotFound,
    /// Requested `max_threads` value is outside the allowed `1..=256` range.
    MaxThreadsInvalid,
    /// Target node or process is no longer alive.
    DeadObject,
    /// `BC_REPLY` was sent with no pending synchronous caller waiting for a reply.
    NoPendingReply,
    /// Target process is currently frozen and rejected a synchronous transaction.
    Frozen,
    /// Target binder node or process died before delivery or registration completed.
    DeadBinder,
    /// Buffer offset or size lies outside the process's mapped `mmap` arena.
    BufferOutOfBounds,
    /// Attempted to free an allocation or range that is not active or was already freed.
    DoubleFree,
    /// Per-process FD translation or deferred-close queue limit was reached.
    FdLimit,
    /// Requested allocation size, alignment, or metadata is invalid.
    InvalidAllocation,
    /// Requested entry or `binderfs` instance already exists.
    AlreadyExists,
    /// Fixed-capacity `binderfs` instance table is full.
    InstanceLimit,
}
