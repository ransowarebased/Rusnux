//! Android Binder / HwBinder / VndBinder ABI constants, structs, and multi-process `no_std` IPC engine.
//!
//! Targets Android 11 / Linux 4.14 binder protocol version 8 (`binderfs`).
//! Pure software, zero external crates, zero Linux code, zero SoC-specific constants.

#[path = "../../include/uapi/linux/android/binder.rs"]
mod abi;
#[path = "binder_selftest.rs"]
mod selftest;

pub use abi::*;
pub use selftest::selftest_binder;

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

/// Errors returned by [`BinderContext`] operations.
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
    /// Fixed-capacity process, node, or reference table is full.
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
}

/// Fixed-capacity `no_std` FIFO ring buffer.
pub struct RingBuf<T: Copy, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T: Copy, const N: usize> Default for RingBuf<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const N: usize> RingBuf<T, N> {
    /// Creates an empty ring buffer with capacity `N`.
    pub const fn new() -> Self {
        Self {
            buf: [None; N],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// Returns the number of elements currently stored.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the buffer contains no elements.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if the buffer has reached capacity `N`.
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// Returns the fixed buffer capacity `N`.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Enqueues `item` at the tail, returning `Err(item)` if full or `N == 0`.
    pub fn push(&mut self, item: T) -> Result<(), T> {
        if N == 0 || self.len == N {
            return Err(item);
        }
        self.buf[self.tail] = Some(item);
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        Ok(())
    }

    /// Dequeues the oldest element from the head, or returns `None` when empty.
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.buf[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        item
    }

    /// Removes all elements and resets head, tail, and length to zero.
    pub fn clear(&mut self) {
        self.buf.fill(None);
        self.head = 0;
        self.tail = 0;
        self.len = 0;
    }
}

/// Registered Binder node owned by a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinderNode {
    /// Kernel-assigned unique node identifier within a [`BinderContext`].
    pub debug_id: u32,
    /// Process ID that owns the underlying Binder object.
    pub owner_pid: i32,
    /// Owner-space userspace pointer to the local object.
    pub ptr: u64,
    /// Opaque cookie associated with the object by its owner.
    pub cookie: u64,
    /// Active strong reference count across clients.
    pub strong_refs: u32,
    /// Active weak reference count across clients.
    pub weak_refs: u32,
    /// `FLAT_BINDER_FLAG_*` flags supplied when the node was created.
    pub flags: u32,
}

/// Client handle referencing a `BinderNode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinderRef {
    /// Per-process client handle descriptor (non-zero; `0` is the context manager).
    pub handle: u32,
    /// Process ID holding this reference.
    pub owner_pid: i32,
    /// Identifier of the referenced [`BinderNode::debug_id`].
    pub target_node_id: u32,
    /// Strong references held by `owner_pid`.
    pub strong_refs: u32,
    /// Weak references held by `owner_pid`.
    pub weak_refs: u32,
    /// Registered death-notification cookie, if any.
    pub death_cookie: Option<u64>,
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

/// Return event queued in a process's inbox for `BINDER_WRITE_READ` read phase.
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
    /// Encodes `BR_TRANSACTION` with its metadata payload.
    Transaction(BinderTransactionData),
    /// Encodes `BR_REPLY` with its metadata payload.
    Reply(BinderTransactionData),
    /// Encodes `BR_DEAD_BINDER` with the subscriber's cookie.
    DeadBinder(u64),
    /// Encodes `BR_CLEAR_DEATH_NOTIFICATION_DONE` with the subscriber's cookie.
    ClearDeathDone(u64),
}

/// Maximum number of concurrent processes registered in one [`BinderContext`].
pub const MAX_BINDER_PROCS: usize = 8;
/// Maximum number of Binder nodes tracked in one [`BinderContext`].
pub const MAX_BINDER_NODES: usize = 32;
/// Maximum number of client handle references tracked in one [`BinderContext`].
pub const MAX_BINDER_REFS: usize = 32;
/// Capacity of the context's transaction log ring buffer.
pub const MAX_BINDER_TXNS: usize = 16;
/// Maximum queued `BR_*` return events per process inbox.
pub const MAX_PROC_INBOX: usize = 4;
/// Maximum nested synchronous callers waiting for a reply from one server process.
pub const MAX_PROC_WAITERS: usize = 4;
/// Maximum translated Binder objects supported in a batch helper.
pub const MAX_TRANSLATED_OBJS: usize = 8;

/// Per-process Binder state (handle counter, looper state, reply stack, return inbox).
pub struct BinderProcState {
    /// Process identifier.
    pub pid: i32,
    /// Effective UID stamped onto outgoing transactions from this process.
    pub euid: u32,
    /// Per-process maximum looper thread limit.
    pub max_threads: u32,
    /// Count of threads currently entered or registered as loopers.
    pub looper_threads: u32,
    /// Next client handle descriptor to allocate (starts at `1`).
    pub next_handle: u32,
    /// Number of `BC_FREE_BUFFER` commands acknowledged by this process.
    pub freed_buffers: u32,
    /// Number of `BC_DEAD_BINDER_DONE` acknowledgements received from this process.
    pub dead_binder_acks: u32,
    /// Stack of caller PIDs awaiting `BC_REPLY` from this process (LIFO).
    reply_waiters: [Option<i32>; MAX_PROC_WAITERS],
    reply_waiters_len: usize,
    /// Pending `BR_*` return events to deliver to `pid`.
    inbox: RingBuf<BinderReturnEvent, MAX_PROC_INBOX>,
}

impl BinderProcState {
    /// Creates initial Binder state for `pid` with effective user ID `euid`.
    pub const fn new(pid: i32, euid: u32) -> Self {
        Self {
            pid,
            euid,
            max_threads: 15,
            looper_threads: 0,
            next_handle: 1, // Handle 0 is reserved for `context_mgr_node`.
            freed_buffers: 0,
            dead_binder_acks: 0,
            reply_waiters: [None; MAX_PROC_WAITERS],
            reply_waiters_len: 0,
            inbox: RingBuf::new(),
        }
    }

    /// Returns the number of queued `BR_*` return events pending for this process.
    pub const fn inbox_len(&self) -> usize {
        self.inbox.len()
    }

    /// Enqueues a return event into this process's inbox.
    pub fn push_event(&mut self, ev: BinderReturnEvent) -> Result<(), BinderError> {
        self.inbox.push(ev).map_err(|_| BinderError::QueueFull)
    }

    /// Dequeues the oldest pending return event, if any.
    pub fn pop_event(&mut self) -> Option<BinderReturnEvent> {
        self.inbox.pop()
    }

    fn push_reply_waiter(&mut self, caller_pid: i32) -> Result<(), BinderError> {
        if self.reply_waiters_len >= MAX_PROC_WAITERS {
            return Err(BinderError::QueueFull);
        }
        self.reply_waiters[self.reply_waiters_len] = Some(caller_pid);
        self.reply_waiters_len += 1;
        Ok(())
    }

    fn pop_reply_waiter(&mut self) -> Option<i32> {
        if self.reply_waiters_len == 0 {
            return None;
        }
        self.reply_waiters_len -= 1;
        self.reply_waiters[self.reply_waiters_len].take()
    }
}

/// Self-contained multi-process `no_std` engine representing one Binder domain
/// (`binder`, `hwbinder`, or `vndbinder`). Separate instances are strictly isolated.
pub struct BinderContext {
    domain: BinderDomain,
    context_mgr_node: Option<u32>,
    max_threads: u32,
    next_node_id: u32,
    next_txn_id: u64,
    procs: [Option<BinderProcState>; MAX_BINDER_PROCS],
    nodes: [Option<BinderNode>; MAX_BINDER_NODES],
    refs: [Option<BinderRef>; MAX_BINDER_REFS],
    txns: RingBuf<BinderTransaction, MAX_BINDER_TXNS>,
}

impl BinderContext {
    /// Creates an empty Binder domain context for `domain`.
    pub const fn new(domain: BinderDomain) -> Self {
        Self {
            domain,
            context_mgr_node: None,
            max_threads: 15,
            next_node_id: 1,
            next_txn_id: 1,
            procs: [const { None }; MAX_BINDER_PROCS],
            nodes: [None; MAX_BINDER_NODES],
            refs: [None; MAX_BINDER_REFS],
            txns: RingBuf::new(),
        }
    }

    /// Resets this context in-place to an empty state for `domain` (zero extra stack copy).
    pub fn reset(&mut self, domain: BinderDomain) {
        self.domain = domain;
        self.context_mgr_node = None;
        self.max_threads = 15;
        self.next_node_id = 1;
        self.next_txn_id = 1;
        for slot in &mut self.procs {
            *slot = None;
        }
        self.nodes.fill(None);
        self.refs.fill(None);
        self.txns.clear();
    }

    /// Returns the [`BinderDomain`] represented by this context.
    pub const fn domain(&self) -> BinderDomain {
        self.domain
    }

    /// Returns the supported [`BinderVersion`] (`protocol_version = 8`).
    pub const fn protocol_version(&self) -> BinderVersion {
        BinderVersion {
            protocol_version: BINDER_CURRENT_PROTOCOL_VERSION,
        }
    }

    /// Sets the domain-wide maximum looper thread limit (`1..=256`).
    pub fn set_max_threads(&mut self, max: u32) -> Result<(), BinderError> {
        if max == 0 || max > 256 {
            return Err(BinderError::MaxThreadsInvalid);
        }
        self.max_threads = max;
        Ok(())
    }

    /// Returns the domain-wide maximum looper thread limit.
    pub const fn max_threads(&self) -> u32 {
        self.max_threads
    }

    /// Registers a process in this Binder domain with default `euid = 0`.
    pub fn register_process(&mut self, pid: i32) -> Result<(), BinderError> {
        self.register_process_with_euid(pid, 0)
    }

    /// Registers a process in this Binder domain with explicit `euid`.
    pub fn register_process_with_euid(&mut self, pid: i32, euid: u32) -> Result<(), BinderError> {
        if self.proc_index(pid).is_some() {
            return Err(BinderError::ProcessAlreadyExists);
        }
        let slot = self
            .procs
            .iter_mut()
            .find(|p| p.is_none())
            .ok_or(BinderError::TableFull)?;
        *slot = Some(BinderProcState::new(pid, euid));
        Ok(())
    }

    /// Unregisters a process, removing its owned nodes, refs, and context manager slot if held.
    pub fn unregister_process(&mut self, pid: i32) -> Result<(), BinderError> {
        let idx = self.proc_index(pid).ok_or(BinderError::ProcessNotFound)?;
        self.procs[idx] = None;

        // Clear context manager if owned by this process.
        if let Some(mgr_id) = self.context_mgr_node {
            if self
                .nodes
                .iter()
                .flatten()
                .any(|n| n.debug_id == mgr_id && n.owner_pid == pid)
            {
                self.context_mgr_node = None;
            }
        }

        // Notify death listeners and remove owned nodes.
        for nslot in &mut self.nodes {
            if let Some(node) = *nslot {
                if node.owner_pid == pid {
                    for r in self.refs.iter_mut().flatten() {
                        if r.target_node_id == node.debug_id {
                            if let Some(cookie) = r.death_cookie.take() {
                                if let Some(listener) = self
                                    .procs
                                    .iter_mut()
                                    .flatten()
                                    .find(|p| p.pid == r.owner_pid)
                                {
                                    let _ = listener.push_event(BinderReturnEvent::DeadBinder(cookie));
                                }
                            }
                        }
                    }
                    *nslot = None;
                }
            }
        }

        // Remove refs owned by this process (decrementing refcounts on surviving target nodes).
        for rslot in &mut self.refs {
            if let Some(r) = *rslot {
                if r.owner_pid == pid {
                    if let Some(node) = self
                        .nodes
                        .iter_mut()
                        .flatten()
                        .find(|n| n.debug_id == r.target_node_id)
                    {
                        node.strong_refs = node.strong_refs.saturating_sub(r.strong_refs);
                        node.weak_refs = node.weak_refs.saturating_sub(r.weak_refs);
                    }
                    *rslot = None;
                }
            }
        }

        Ok(())
    }

    /// Returns `true` if `pid` is registered in this Binder domain.
    pub fn is_process_registered(&self, pid: i32) -> bool {
        self.proc_index(pid).is_some()
    }

    /// Returns a shared reference to the [`BinderProcState`] for `pid`, if registered.
    pub fn proc_state(&self, pid: i32) -> Option<&BinderProcState> {
        self.procs.iter().flatten().find(|p| p.pid == pid)
    }

    fn proc_index(&self, pid: i32) -> Option<usize> {
        self.procs
            .iter()
            .position(|opt| matches!(opt, Some(p) if p.pid == pid))
    }

    fn ensure_proc(&mut self, pid: i32) -> Result<usize, BinderError> {
        if let Some(idx) = self.proc_index(pid) {
            return Ok(idx);
        }
        self.register_process(pid)?;
        self.proc_index(pid).ok_or(BinderError::ProcessNotFound)
    }

    /// Registers the domain's context manager (`servicemanager` / `hwservicemanager` / `vndservicemanager`)
    /// at reserved handle `0`.
    pub fn set_context_mgr(&mut self, owner_pid: i32, flags: u32) -> Result<u32, BinderError> {
        if self.context_mgr_node.is_some() {
            return Err(BinderError::AlreadyHasContextMgr);
        }
        let _ = self.ensure_proc(owner_pid)?;
        let node_id = self.create_node(owner_pid, 0, 0, flags)?;
        self.context_mgr_node = Some(node_id);
        Ok(node_id)
    }

    /// Returns the node ID of the registered context manager, if present.
    pub const fn context_mgr_node(&self) -> Option<u32> {
        self.context_mgr_node
    }

    /// Creates a new [`BinderNode`] owned by `owner_pid` and returns its `debug_id`.
    pub fn create_node(
        &mut self,
        owner_pid: i32,
        ptr: u64,
        cookie: u64,
        flags: u32,
    ) -> Result<u32, BinderError> {
        let slot = self
            .nodes
            .iter_mut()
            .find(|n| n.is_none())
            .ok_or(BinderError::TableFull)?;
        let id = self.next_node_id;
        self.next_node_id += 1;
        *slot = Some(BinderNode {
            debug_id: id,
            owner_pid,
            ptr,
            cookie,
            strong_refs: 1,
            weak_refs: 0,
            flags,
        });
        Ok(id)
    }

    fn find_or_create_node(
        &mut self,
        owner_pid: i32,
        ptr: u64,
        cookie: u64,
        flags: u32,
    ) -> Result<u32, BinderError> {
        if let Some(node) = self
            .nodes
            .iter()
            .flatten()
            .find(|n| n.owner_pid == owner_pid && n.ptr == ptr && n.cookie == cookie)
        {
            return Ok(node.debug_id);
        }
        self.create_node(owner_pid, ptr, cookie, flags)
    }

    /// Creates (or reuses) a per-process client handle referencing `target_node_id`.
    /// Handle `0` is always reserved for `context_mgr_node`.
    pub fn create_ref(&mut self, owner_pid: i32, target_node_id: u32) -> Result<u32, BinderError> {
        if let Some(existing) = self
            .refs
            .iter_mut()
            .flatten()
            .find(|r| r.owner_pid == owner_pid && r.target_node_id == target_node_id)
        {
            existing.strong_refs = existing.strong_refs.saturating_add(1);
            let h = existing.handle;
            if let Some(node) = self
                .nodes
                .iter_mut()
                .flatten()
                .find(|n| n.debug_id == target_node_id)
            {
                node.strong_refs = node.strong_refs.saturating_add(1);
            }
            return Ok(h);
        }

        let proc_idx = self.ensure_proc(owner_pid)?;
        if !self
            .nodes
            .iter()
            .flatten()
            .any(|n| n.debug_id == target_node_id)
        {
            return Err(BinderError::NodeNotFound);
        }
        let slot = self
            .refs
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(BinderError::TableFull)?;
        let handle = if let Some(p) = self.procs[proc_idx].as_mut() {
            let h = p.next_handle;
            p.next_handle = p.next_handle.saturating_add(1).max(1);
            h
        } else {
            return Err(BinderError::ProcessNotFound);
        };
        if let Some(node) = self
            .nodes
            .iter_mut()
            .flatten()
            .find(|n| n.debug_id == target_node_id)
        {
            node.strong_refs = node.strong_refs.saturating_add(1);
        }
        *slot = Some(BinderRef {
            handle,
            owner_pid,
            target_node_id,
            strong_refs: 1,
            weak_refs: 0,
            death_cookie: None,
        });
        Ok(handle)
    }

    /// Resolves `handle` in `owner_pid`'s handle table to its target [`BinderNode`].
    pub fn resolve_handle(&self, owner_pid: i32, handle: u32) -> Result<BinderNode, BinderError> {
        let target_id = if handle == 0 {
            self.context_mgr_node.ok_or(BinderError::NoContextMgr)?
        } else {
            self.refs
                .iter()
                .flatten()
                .find(|r| r.owner_pid == owner_pid && r.handle == handle)
                .map(|r| r.target_node_id)
                .ok_or(BinderError::InvalidHandle)?
        };
        self.nodes
            .iter()
            .flatten()
            .copied()
            .find(|n| n.debug_id == target_id)
            .ok_or(BinderError::DeadObject)
    }

    /// Increments the strong (`strong == true`) or weak reference count for `handle`.
    pub fn inc_ref(&mut self, owner_pid: i32, handle: u32, strong: bool) -> Result<(), BinderError> {
        if handle == 0 {
            let mgr_id = self.context_mgr_node.ok_or(BinderError::NoContextMgr)?;
            let node = self
                .nodes
                .iter_mut()
                .flatten()
                .find(|n| n.debug_id == mgr_id)
                .ok_or(BinderError::DeadObject)?;
            if strong {
                node.strong_refs = node.strong_refs.saturating_add(1);
            } else {
                node.weak_refs = node.weak_refs.saturating_add(1);
            }
            return Ok(());
        }
        let target_id = {
            let r = self
                .refs
                .iter_mut()
                .flatten()
                .find(|r| r.owner_pid == owner_pid && r.handle == handle)
                .ok_or(BinderError::InvalidHandle)?;
            if strong {
                r.strong_refs = r.strong_refs.saturating_add(1);
            } else {
                r.weak_refs = r.weak_refs.saturating_add(1);
            }
            r.target_node_id
        };
        if let Some(node) = self
            .nodes
            .iter_mut()
            .flatten()
            .find(|n| n.debug_id == target_id)
        {
            if strong {
                node.strong_refs = node.strong_refs.saturating_add(1);
            } else {
                node.weak_refs = node.weak_refs.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Decrements the strong (`strong == true`) or weak reference count for `handle`, dropping
    /// non-zero handles whose strong and weak counts both reach zero.
    pub fn dec_ref(&mut self, owner_pid: i32, handle: u32, strong: bool) -> Result<(), BinderError> {
        if handle == 0 {
            let mgr_id = self.context_mgr_node.ok_or(BinderError::NoContextMgr)?;
            let node = self
                .nodes
                .iter_mut()
                .flatten()
                .find(|n| n.debug_id == mgr_id)
                .ok_or(BinderError::DeadObject)?;
            if strong {
                node.strong_refs = node.strong_refs.saturating_sub(1);
            } else {
                node.weak_refs = node.weak_refs.saturating_sub(1);
            }
            return Ok(());
        }
        let idx = self
            .refs
            .iter()
            .position(|opt| matches!(opt, Some(r) if r.owner_pid == owner_pid && r.handle == handle))
            .ok_or(BinderError::InvalidHandle)?;
        let (target_id, drop_ref) = if let Some(r) = self.refs[idx].as_mut() {
            if strong {
                r.strong_refs = r.strong_refs.saturating_sub(1);
            } else {
                r.weak_refs = r.weak_refs.saturating_sub(1);
            }
            (r.target_node_id, r.strong_refs == 0 && r.weak_refs == 0)
        } else {
            return Err(BinderError::InvalidHandle);
        };
        if let Some(node) = self
            .nodes
            .iter_mut()
            .flatten()
            .find(|n| n.debug_id == target_id)
        {
            if strong {
                node.strong_refs = node.strong_refs.saturating_sub(1);
            } else {
                node.weak_refs = node.weak_refs.saturating_sub(1);
            }
        }
        if drop_ref {
            self.refs[idx] = None;
        }
        Ok(())
    }

    /// Translates a [`FlatBinderObject`] from `from_pid` into `to_pid`'s address space:
    /// - `BINDER_TYPE_BINDER` / `WEAK_BINDER` -> creates/finds node owned by `from_pid`
    ///   and emits `BINDER_TYPE_HANDLE` / `WEAK_HANDLE` in `to_pid`.
    /// - `BINDER_TYPE_HANDLE` / `WEAK_HANDLE` -> if `to_pid` owns the node, converts back
    ///   to `BINDER_TYPE_BINDER` / `WEAK_BINDER`; otherwise creates/reuses handle in `to_pid`.
    pub fn translate_flat_object(
        &mut self,
        from_pid: i32,
        to_pid: i32,
        obj: &mut FlatBinderObject,
    ) -> Result<(), BinderError> {
        match obj.hdr.obj_type {
            BINDER_TYPE_BINDER | BINDER_TYPE_WEAK_BINDER => {
                let is_strong = obj.hdr.obj_type == BINDER_TYPE_BINDER;
                let node_id =
                    self.find_or_create_node(from_pid, obj.binder_or_handle, obj.cookie, obj.flags)?;
                let target_handle = self.create_ref(to_pid, node_id)?;
                obj.hdr.obj_type = if is_strong {
                    BINDER_TYPE_HANDLE
                } else {
                    BINDER_TYPE_WEAK_HANDLE
                };
                obj.binder_or_handle = u64::from(target_handle);
                obj.cookie = 0;
                Ok(())
            }
            BINDER_TYPE_HANDLE | BINDER_TYPE_WEAK_HANDLE => {
                let is_strong = obj.hdr.obj_type == BINDER_TYPE_HANDLE;
                let src_handle = obj.binder_or_handle as u32;
                let node = self.resolve_handle(from_pid, src_handle)?;
                if node.owner_pid == to_pid {
                    obj.hdr.obj_type = if is_strong {
                        BINDER_TYPE_BINDER
                    } else {
                        BINDER_TYPE_WEAK_BINDER
                    };
                    obj.binder_or_handle = node.ptr;
                    obj.cookie = node.cookie;
                } else {
                    let dst_handle = self.create_ref(to_pid, node.debug_id)?;
                    obj.binder_or_handle = u64::from(dst_handle);
                    obj.cookie = 0;
                }
                Ok(())
            }
            BINDER_TYPE_FD | BINDER_TYPE_FDA | BINDER_TYPE_PTR => Ok(()),
            _ => Err(BinderError::InvalidHandle),
        }
    }

    /// Translates an array of [`FlatBinderObject`] references attached to a transaction.
    pub fn translate_objects_slice(
        &mut self,
        from_pid: i32,
        to_pid: i32,
        objs: &mut [FlatBinderObject],
    ) -> Result<(), BinderError> {
        for obj in objs {
            self.translate_flat_object(from_pid, to_pid, obj)?;
        }
        Ok(())
    }

    /// Submits a `BC_TRANSACTION` from `from_pid` to the resolved target handle owner,
    /// enqueuing `BR_TRANSACTION_COMPLETE` in `from_pid` and `BR_TRANSACTION` in target inbox.
    pub fn send_transaction(
        &mut self,
        from_pid: i32,
        from_euid: u32,
        mut data: BinderTransactionData,
        objs: Option<&mut [FlatBinderObject]>,
    ) -> Result<u64, BinderError> {
        let from_idx = self.ensure_proc(from_pid)?;
        let target_handle = data.target as u32;
        let target_node = match self.resolve_handle(from_pid, target_handle) {
            Ok(n) => n,
            Err(e) => {
                if let Some(p) = self.procs[from_idx].as_mut() {
                    let _ = p.push_event(BinderReturnEvent::DeadReply);
                }
                return Err(e);
            }
        };
        let to_pid = target_node.owner_pid;
        let to_idx = self.ensure_proc(to_pid)?;

        if let Some(slice) = objs {
            self.translate_objects_slice(from_pid, to_pid, slice)?;
        }

        let is_oneway = (data.flags & TF_ONE_WAY) != 0;
        data.target = target_node.ptr;
        data.cookie = target_node.cookie;
        data.sender_pid = from_pid;
        data.sender_euid = from_euid;

        let txn_id = self.next_txn_id;
        self.next_txn_id += 1;

        if !is_oneway {
            if let Some(target_proc) = self.procs[to_idx].as_mut() {
                target_proc.push_reply_waiter(from_pid)?;
            }
        }
        if let Some(from_proc) = self.procs[from_idx].as_mut() {
            from_proc.push_event(BinderReturnEvent::TransactionComplete)?;
        }
        if let Some(target_proc) = self.procs[to_idx].as_mut() {
            target_proc.push_event(BinderReturnEvent::Transaction(data))?;
        }
        let _ = self.txns.push(BinderTransaction {
            txn_id,
            from_pid,
            to_pid,
            is_reply: false,
            is_oneway,
            data,
        });
        Ok(txn_id)
    }

    /// Submits a `BC_REPLY` from `server_pid` back to the caller popped from `reply_waiters`,
    /// enqueuing `BR_TRANSACTION_COMPLETE` in `server_pid` and `BR_REPLY` in caller inbox.
    pub fn send_reply(
        &mut self,
        server_pid: i32,
        server_euid: u32,
        mut data: BinderTransactionData,
        objs: Option<&mut [FlatBinderObject]>,
    ) -> Result<u64, BinderError> {
        let server_idx = self.ensure_proc(server_pid)?;
        let caller_pid = self.procs[server_idx]
            .as_mut()
            .and_then(|p| p.pop_reply_waiter())
            .ok_or(BinderError::NoPendingReply)?;
        let caller_idx = match self.proc_index(caller_pid) {
            Some(i) => i,
            None => {
                if let Some(sp) = self.procs[server_idx].as_mut() {
                    let _ = sp.push_event(BinderReturnEvent::DeadReply);
                }
                return Err(BinderError::DeadObject);
            }
        };

        if let Some(slice) = objs {
            self.translate_objects_slice(server_pid, caller_pid, slice)?;
        }

        data.sender_pid = server_pid;
        data.sender_euid = server_euid;

        let txn_id = self.next_txn_id;
        self.next_txn_id += 1;

        if let Some(sp) = self.procs[server_idx].as_mut() {
            sp.push_event(BinderReturnEvent::TransactionComplete)?;
        }
        if let Some(cp) = self.procs[caller_idx].as_mut() {
            cp.push_event(BinderReturnEvent::Reply(data))?;
        }
        let _ = self.txns.push(BinderTransaction {
            txn_id,
            from_pid: server_pid,
            to_pid: caller_pid,
            is_reply: true,
            is_oneway: false,
            data,
        });
        Ok(txn_id)
    }

    /// Legacy enqueue helper kept for compatibility.
    pub fn enqueue_transaction(
        &mut self,
        from_pid: i32,
        from_euid: u32,
        mut data: BinderTransactionData,
        is_reply: bool,
    ) -> Result<u64, BinderError> {
        let target_handle = data.target as u32;
        let to_pid = if is_reply {
            data.sender_pid
        } else {
            self.resolve_handle(from_pid, target_handle)?.owner_pid
        };
        data.sender_pid = from_pid;
        data.sender_euid = from_euid;
        let txn_id = self.next_txn_id;
        self.next_txn_id += 1;
        let txn = BinderTransaction {
            txn_id,
            from_pid,
            to_pid,
            is_reply,
            is_oneway: (data.flags & TF_ONE_WAY) != 0,
            data,
        };
        self.txns.push(txn).map_err(|_| BinderError::QueueFull)?;
        Ok(txn_id)
    }

    /// Removes and returns the oldest transaction from the context's transaction ring.
    pub fn dequeue_transaction(&mut self) -> Option<BinderTransaction> {
        self.txns.pop()
    }

    /// Returns the number of transactions currently stored in the context's transaction ring.
    pub const fn pending_transactions(&self) -> usize {
        self.txns.len()
    }

    /// Processes a raw `BINDER_WRITE_READ` buffer pair for `pid`.
    ///
    /// Decodes `BC_*` commands from `write_buf` and encodes queued `BR_*` return events
    /// into `read_buf`. Returns `(write_consumed, read_consumed)`.
    pub fn process_write_read(
        &mut self,
        pid: i32,
        write_buf: &[u8],
        read_buf: &mut [u8],
    ) -> Result<(usize, usize), BinderError> {
        let proc_idx = self.ensure_proc(pid)?;
        let euid = self.procs[proc_idx].as_ref().map(|p| p.euid).unwrap_or(0);

        let mut wpos = 0usize;
        while wpos + 4 <= write_buf.len() {
            let cmd = u32::from_le_bytes([
                write_buf[wpos],
                write_buf[wpos + 1],
                write_buf[wpos + 2],
                write_buf[wpos + 3],
            ]);
            wpos += 4;
            match cmd {
                BC_TRANSACTION => {
                    let sz = core::mem::size_of::<BinderTransactionData>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let txn = read_unaligned_le::<BinderTransactionData>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    self.send_transaction(pid, euid, txn, None)?;
                }
                BC_REPLY => {
                    let sz = core::mem::size_of::<BinderTransactionData>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let txn = read_unaligned_le::<BinderTransactionData>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    self.send_reply(pid, euid, txn, None)?;
                }
                BC_FREE_BUFFER => {
                    if wpos + 8 > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    wpos += 8;
                    if let Some(p) = self.procs[proc_idx].as_mut() {
                        p.freed_buffers = p.freed_buffers.saturating_add(1);
                    }
                }
                BC_INCREFS => {
                    let handle = read_u32_checked(write_buf, &mut wpos)?;
                    self.inc_ref(pid, handle, false)?;
                }
                BC_ACQUIRE => {
                    let handle = read_u32_checked(write_buf, &mut wpos)?;
                    self.inc_ref(pid, handle, true)?;
                }
                BC_RELEASE => {
                    let handle = read_u32_checked(write_buf, &mut wpos)?;
                    self.dec_ref(pid, handle, true)?;
                }
                BC_DECREFS => {
                    let handle = read_u32_checked(write_buf, &mut wpos)?;
                    self.dec_ref(pid, handle, false)?;
                }
                BC_ENTER_LOOPER | BC_REGISTER_LOOPER => {
                    if let Some(p) = self.procs[proc_idx].as_mut() {
                        p.looper_threads = p.looper_threads.saturating_add(1);
                    }
                }
                BC_EXIT_LOOPER => {
                    if let Some(p) = self.procs[proc_idx].as_mut() {
                        p.looper_threads = p.looper_threads.saturating_sub(1);
                    }
                }
                BC_DEAD_BINDER_DONE => {
                    if wpos + 8 > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    wpos += 8;
                    if let Some(p) = self.procs[proc_idx].as_mut() {
                        p.dead_binder_acks = p.dead_binder_acks.saturating_add(1);
                    }
                }
                BC_REQUEST_DEATH_NOTIFICATION => {
                    let sz = core::mem::size_of::<BinderHandleCookie>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let hc = read_unaligned_le::<BinderHandleCookie>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    let r = self
                        .refs
                        .iter_mut()
                        .flatten()
                        .find(|r| r.owner_pid == pid && r.handle == hc.handle)
                        .ok_or(BinderError::InvalidHandle)?;
                    r.death_cookie = Some(hc.cookie);
                }
                BC_CLEAR_DEATH_NOTIFICATION => {
                    let sz = core::mem::size_of::<BinderHandleCookie>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let hc = read_unaligned_le::<BinderHandleCookie>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    let r = self
                        .refs
                        .iter_mut()
                        .flatten()
                        .find(|r| r.owner_pid == pid && r.handle == hc.handle)
                        .ok_or(BinderError::InvalidHandle)?;
                    r.death_cookie = None;
                    if let Some(p) = self.procs[proc_idx].as_mut() {
                        let _ = p.push_event(BinderReturnEvent::ClearDeathDone(hc.cookie));
                    }
                }
                _ => return Err(BinderError::InvalidCommand),
            }
        }

        // Encode queued return events into `read_buf`.
        let mut rpos = 0usize;
        while let Some(ev) = self.procs[proc_idx].as_mut().and_then(|p| p.pop_event()) {
            let needed = match ev {
                BinderReturnEvent::Noop
                | BinderReturnEvent::TransactionComplete
                | BinderReturnEvent::DeadReply
                | BinderReturnEvent::FailedReply => 4,
                BinderReturnEvent::Transaction(_) | BinderReturnEvent::Reply(_) => {
                    4 + core::mem::size_of::<BinderTransactionData>()
                }
                BinderReturnEvent::DeadBinder(_) | BinderReturnEvent::ClearDeathDone(_) => 12,
            };
            if rpos + needed > read_buf.len() {
                // Re-queue at tail? Simpler: fail only if caller buffer cannot fit even 1 event.
                if let Some(p) = self.procs[proc_idx].as_mut() {
                    let _ = p.push_event(ev);
                }
                break;
            }
            match ev {
                BinderReturnEvent::Noop => {
                    read_buf[rpos..rpos + 4].copy_from_slice(&BR_NOOP.to_le_bytes());
                    rpos += 4;
                }
                BinderReturnEvent::TransactionComplete => {
                    read_buf[rpos..rpos + 4].copy_from_slice(&BR_TRANSACTION_COMPLETE.to_le_bytes());
                    rpos += 4;
                }
                BinderReturnEvent::DeadReply => {
                    read_buf[rpos..rpos + 4].copy_from_slice(&BR_DEAD_REPLY.to_le_bytes());
                    rpos += 4;
                }
                BinderReturnEvent::FailedReply => {
                    read_buf[rpos..rpos + 4].copy_from_slice(&BR_FAILED_REPLY.to_le_bytes());
                    rpos += 4;
                }
                BinderReturnEvent::Transaction(data) => {
                    read_buf[rpos..rpos + 4].copy_from_slice(&BR_TRANSACTION.to_le_bytes());
                    rpos += 4;
                    let sz = core::mem::size_of::<BinderTransactionData>();
                    write_txn_data_le(&data, &mut read_buf[rpos..rpos + sz]);
                    rpos += sz;
                }
                BinderReturnEvent::Reply(data) => {
                    read_buf[rpos..rpos + 4].copy_from_slice(&BR_REPLY.to_le_bytes());
                    rpos += 4;
                    let sz = core::mem::size_of::<BinderTransactionData>();
                    write_txn_data_le(&data, &mut read_buf[rpos..rpos + sz]);
                    rpos += sz;
                }
                BinderReturnEvent::DeadBinder(cookie) => {
                    read_buf[rpos..rpos + 4].copy_from_slice(&BR_DEAD_BINDER.to_le_bytes());
                    rpos += 4;
                    read_buf[rpos..rpos + 8].copy_from_slice(&cookie.to_le_bytes());
                    rpos += 8;
                }
                BinderReturnEvent::ClearDeathDone(cookie) => {
                    read_buf[rpos..rpos + 4]
                        .copy_from_slice(&BR_CLEAR_DEATH_NOTIFICATION_DONE.to_le_bytes());
                    rpos += 4;
                    read_buf[rpos..rpos + 8].copy_from_slice(&cookie.to_le_bytes());
                    rpos += 8;
                }
            }
        }

        Ok((wpos, rpos))
    }
}

fn read_u32_checked(buf: &[u8], pos: &mut usize) -> Result<u32, BinderError> {
    if *pos + 4 > buf.len() {
        return Err(BinderError::BufferTooSmall);
    }
    let val = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(val)
}

fn read_unaligned_le<T: Copy>(src: &[u8]) -> T {
    debug_assert!(src.len() == core::mem::size_of::<T>());
    // SAFETY: Internal callers pass a slice of length `size_of::<T>()` and plain-old-data
    // `#[repr(C)]` ABI integer structs (`BinderTransactionData`, `BinderHandleCookie`) for which
    // every bit pattern is valid. Native-endian layout matches little-endian on AArch64.
    unsafe { core::ptr::read_unaligned(src.as_ptr().cast::<T>()) }
}

fn write_txn_data_le(val: &BinderTransactionData, dst: &mut [u8]) {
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
