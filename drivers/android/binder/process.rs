//! Per-process Binder state aggregating arena allocation, pages, freeze, threads, and inbox.

use super::allocation::{Allocation, AllocationLayout, AllocationMeta};
use super::deferred_close::DeferredCloseQueue;
use super::defs::{
    BinderReturnEvent, MAX_NODE_DEATH_SUBS, MAX_PROC_ALLOCS, MAX_PROC_INBOX, MAX_PROC_THREADS,
    MAX_PROC_WAITERS,
};
use super::error::BinderError;
use super::freeze::FreezeState;
use super::node::DeathNotification;
use super::page_range::PageRangeTracker;
use super::range_alloc::RangeAlloc;
use super::ring::RingBuf;
use super::thread::BinderThread;

/// Per-process Binder state (handle counter, arena, pages, freeze, threads, reply stack, inbox).
pub struct BinderProcState {
    /// Process identifier.
    pub pid: i32,
    /// Effective UID stamped onto outgoing transactions from this process.
    pub euid: u32,
    /// Number of open Binder file descriptors currently held by this process.
    pub open_count: usize,
    /// Scheduler task identifier currently blocked waiting on this process's inbox, if any.
    pub waiter_tid: Option<u64>,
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
    /// Base userspace virtual address of this process's `mmap` transaction arena.
    pub arena_base: u64,
    /// Range allocator managing byte offsets inside the `mmap` arena.
    pub range_alloc: RangeAlloc,
    /// Active transaction buffer descriptors owned by this process.
    pub allocations: [Option<Allocation>; MAX_PROC_ALLOCS],
    /// Tracker for backing 4 KiB pages of the `mmap` arena.
    pub page_range: PageRangeTracker,
    /// Freeze state and transaction-arrival flags (`BINDER_FREEZE`).
    pub freeze: FreezeState,
    /// Queue of `(pid, fd)` pairs awaiting safe deferred close outside the Binder lock.
    pub deferred_closes: DeferredCloseQueue,
    /// Per-thread looper state and synchronous call stacks.
    pub threads: [Option<BinderThread>; MAX_PROC_THREADS],
    /// Pending death notifications received by this process awaiting acknowledgement.
    death_notifications: [Option<DeathNotification>; MAX_NODE_DEATH_SUBS],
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
            open_count: 0,
            waiter_tid: None,
            max_threads: 15,
            looper_threads: 0,
            next_handle: 1, // Handle 0 is reserved for `context_mgr_node`.
            freed_buffers: 0,
            dead_binder_acks: 0,
            arena_base: 0,
            range_alloc: RangeAlloc::new(0),
            allocations: [None; MAX_PROC_ALLOCS],
            page_range: PageRangeTracker::new(),
            freeze: FreezeState::new(),
            deferred_closes: DeferredCloseQueue::new(),
            threads: [const { None }; MAX_PROC_THREADS],
            death_notifications: [None; MAX_NODE_DEATH_SUBS],
            reply_waiters: [None; MAX_PROC_WAITERS],
            reply_waiters_len: 0,
            inbox: RingBuf::new(),
        }
    }

    /// Increments the per-process open descriptor count and returns the new count.
    pub fn inc_open(&mut self) -> usize {
        self.open_count = self.open_count.saturating_add(1);
        self.open_count
    }

    /// Decrements the per-process open descriptor count (saturating at `0`) and returns the new count.
    pub fn dec_open(&mut self) -> usize {
        self.open_count = self.open_count.saturating_sub(1);
        self.open_count
    }

    /// Records (or clears) the scheduler task ID waiting on this process's inbox.
    pub fn set_waiter(&mut self, tid: Option<u64>) {
        self.waiter_tid = tid;
    }

    /// Takes and clears the scheduler task ID waiting on this process's inbox, if any.
    pub fn take_waiter(&mut self) -> Option<u64> {
        self.waiter_tid.take()
    }

    /// Returns `true` if the process or any tracked thread has queued `BR_*` return events.
    pub fn has_pending_work(&self) -> bool {
        !self.inbox.is_empty() || self.threads.iter().flatten().any(|t| t.inbox_len() > 0)
    }

    /// Returns the number of queued `BR_*` return events pending for this process.
    pub const fn inbox_len(&self) -> usize {
        self.inbox.len()
    }

    /// Enqueues a return event into this process's inbox.
    pub fn push_event(&mut self, ev: BinderReturnEvent) -> Result<(), BinderError> {
        self.inbox.push(ev).map_err(|_| BinderError::QueueFull)
    }

    /// Re-queues a return event at the head of this process's inbox to preserve FIFO order.
    pub fn push_event_front(&mut self, ev: BinderReturnEvent) -> Result<(), BinderError> {
        self.inbox
            .push_front(ev)
            .map_err(|_| BinderError::QueueFull)
    }

    /// Dequeues the oldest pending return event, if any.
    pub fn pop_event(&mut self) -> Option<BinderReturnEvent> {
        self.inbox.pop()
    }

    /// Pushes a caller PID onto the LIFO reply-waiter stack.
    pub(super) fn push_reply_waiter(&mut self, caller_pid: i32) -> Result<(), BinderError> {
        if self.reply_waiters_len >= MAX_PROC_WAITERS {
            return Err(BinderError::QueueFull);
        }
        self.reply_waiters[self.reply_waiters_len] = Some(caller_pid);
        self.reply_waiters_len += 1;
        Ok(())
    }

    /// Caller PID that the next `BC_REPLY` will answer.
    pub fn peek_reply_waiter(&self) -> Option<i32> {
        self.reply_waiters_len
            .checked_sub(1)
            .and_then(|top| self.reply_waiters[top])
    }

    /// Pops the most recent caller PID awaiting a `BC_REPLY`.
    pub(super) fn pop_reply_waiter(&mut self) -> Option<i32> {
        if self.reply_waiters_len == 0 {
            return None;
        }
        self.reply_waiters_len -= 1;
        self.reply_waiters[self.reply_waiters_len].take()
    }

    /// Configures the `mmap` arena backing this process's incoming transaction buffers.
    ///
    /// Callers replacing an arena that already holds physical frames should drain them first via
    /// `self.page_range.take_all_pages(...)` or `self.page_range.drain_all_pages(...)`.
    pub fn set_mmap_arena(&mut self, base: u64, size: usize) {
        self.arena_base = base;
        self.range_alloc.reset(size);
        self.page_range.configure(size);
        self.allocations.fill(None);
    }

    /// Allocates an incoming transaction buffer inside the process's `mmap` arena using an
    /// explicit 8-byte-aligned `offsets_offset` computed from `data_size`.
    pub fn alloc_buffer_layout(
        &mut self,
        data_size: usize,
        offsets_size: usize,
        buffers_size: usize,
        sender_pid: i32,
        clear_on_free: bool,
    ) -> Result<Allocation, BinderError> {
        let (offsets_offset, total_size) =
            Allocation::aligned_layout(data_size, offsets_size, buffers_size)?;
        if total_size == 0 {
            return Err(BinderError::InvalidAllocation);
        }
        let slot_idx = self
            .allocations
            .iter()
            .position(Option::is_none)
            .ok_or(BinderError::TableFull)?;
        let offset = self.range_alloc.alloc(total_size)?;
        if let Err(err) = self.page_range.map_range(offset, total_size) {
            let _ = self.range_alloc.free(offset, total_size);
            return Err(err);
        }
        let user_ptr = self.arena_base.saturating_add(offset as u64);
        let alloc = Allocation::new_with_layout(
            AllocationLayout {
                offset,
                size: total_size,
                data_size,
                offsets_offset,
                offsets_size,
                buffers_size,
            },
            AllocationMeta {
                sender_pid,
                user_ptr,
                clear_on_free,
                free_on_drop: true,
            },
        );
        self.allocations[slot_idx] = Some(alloc);
        Ok(alloc)
    }

    /// Allocates an incoming transaction buffer inside the process's `mmap` arena.
    pub fn alloc_buffer(
        &mut self,
        size: usize,
        offsets_size: usize,
        buffers_size: usize,
        sender_pid: i32,
        clear_on_free: bool,
    ) -> Result<Allocation, BinderError> {
        let slot_idx = self
            .allocations
            .iter()
            .position(Option::is_none)
            .ok_or(BinderError::TableFull)?;
        let offset = self.range_alloc.alloc(size)?;
        if let Err(err) = self.page_range.map_range(offset, size) {
            let _ = self.range_alloc.free(offset, size);
            return Err(err);
        }
        let user_ptr = self.arena_base.saturating_add(offset as u64);
        let alloc = Allocation::new(
            offset,
            size,
            offsets_size,
            buffers_size,
            AllocationMeta {
                sender_pid,
                user_ptr,
                clear_on_free,
                free_on_drop: true,
            },
        );
        self.allocations[slot_idx] = Some(alloc);
        Ok(alloc)
    }

    /// Releases an active allocation identified by its `user_ptr` or raw arena `offset`.
    ///
    /// Backing pages are marked shrinkable for subsequent reclaim.
    pub fn free_buffer(&mut self, user_ptr_or_offset: u64) -> Result<Allocation, BinderError> {
        let idx = self
            .allocations
            .iter()
            .position(|opt| match opt {
                Some(a) => a.user_ptr == user_ptr_or_offset || a.offset as u64 == user_ptr_or_offset,
                None => false,
            })
            .ok_or(BinderError::DoubleFree)?;
        let alloc = self.allocations[idx]
            .take()
            .ok_or(BinderError::DoubleFree)?;
        self.range_alloc.free(alloc.offset, alloc.size)?;
        let _ = self.page_range.mark_shrinkable(alloc.offset, alloc.size);
        self.freed_buffers = self.freed_buffers.saturating_add(1);
        Ok(alloc)
    }

    /// Releases an active allocation, zeroing its backing PMM pages first via `zero_pa_slice`
    /// when `alloc.clear_on_free` is set, and marks its pages shrinkable.
    pub fn free_buffer_with_zero<Z: FnMut(u64, usize, usize)>(
        &mut self,
        user_ptr_or_offset: u64,
        zero_pa_slice: Z,
    ) -> Result<Allocation, BinderError> {
        let idx = self
            .allocations
            .iter()
            .position(|opt| match opt {
                Some(a) => a.user_ptr == user_ptr_or_offset || a.offset as u64 == user_ptr_or_offset,
                None => false,
            })
            .ok_or(BinderError::DoubleFree)?;
        let alloc = self.allocations[idx]
            .take()
            .ok_or(BinderError::DoubleFree)?;
        if alloc.clear_on_free {
            let _ = self
                .page_range
                .zero_range(alloc.offset, alloc.size, zero_pa_slice);
        }
        self.range_alloc.free(alloc.offset, alloc.size)?;
        let _ = self.page_range.mark_shrinkable(alloc.offset, alloc.size);
        self.freed_buffers = self.freed_buffers.saturating_add(1);
        Ok(alloc)
    }

    /// Looks up an active allocation matching `user_ptr` or raw arena `offset`.
    pub fn find_allocation(&self, user_ptr_or_offset: u64) -> Option<&Allocation> {
        self.allocations.iter().flatten().find(|a| {
            a.user_ptr == user_ptr_or_offset || a.offset as u64 == user_ptr_or_offset
        })
    }

    /// Returns the number of currently active buffer allocations.
    pub fn active_allocation_count(&self) -> usize {
        self.allocations.iter().flatten().count()
    }

    /// Finds or allocates a [`BinderThread`] slot for `tid`.
    pub fn ensure_thread(&mut self, tid: i32) -> Result<&mut BinderThread, BinderError> {
        if let Some(pos) = self
            .threads
            .iter()
            .position(|opt| matches!(opt, Some(t) if t.tid == tid))
        {
            return self.threads[pos]
                .as_mut()
                .ok_or(BinderError::ProcessNotFound);
        }
        let pos = self
            .threads
            .iter()
            .position(Option::is_none)
            .ok_or(BinderError::TableFull)?;
        self.threads[pos] = Some(BinderThread::new(tid));
        self.threads[pos]
            .as_mut()
            .ok_or(BinderError::TableFull)
    }

    /// Returns a shared reference to the thread record for `tid`, if tracked.
    pub fn thread(&self, tid: i32) -> Option<&BinderThread> {
        self.threads.iter().flatten().find(|t| t.tid == tid)
    }

    /// Returns a mutable reference to the thread record for `tid`, if tracked.
    pub fn thread_mut(&mut self, tid: i32) -> Option<&mut BinderThread> {
        self.threads.iter_mut().flatten().find(|t| t.tid == tid)
    }

    /// Removes the thread record for `tid`, returning `true` if one existed.
    pub fn remove_thread(&mut self, tid: i32) -> bool {
        if let Some(slot) = self
            .threads
            .iter_mut()
            .find(|opt| matches!(opt, Some(t) if t.tid == tid))
        {
            *slot = None;
            return true;
        }
        false
    }

    /// Drains pending deferred FD closes by invoking `f(pid, fd)` outside the Binder lock.
    pub fn drain_deferred_closes<F>(&mut self, f: F) -> usize
    where
        F: FnMut(i32, i32),
    {
        self.deferred_closes.drain_with(f)
    }

    /// Tracks a delivered death notification cookie pending `BC_DEAD_BINDER_DONE`.
    pub(super) fn record_pending_death(&mut self, cookie: u64) {
        if let Some(slot) = self.death_notifications.iter_mut().find(|s| s.is_none()) {
            *slot = Some(DeathNotification::new(self.pid, cookie));
        }
    }

    /// Acknowledges a `BC_DEAD_BINDER_DONE` cookie from userspace.
    pub fn ack_death(&mut self, cookie: u64) {
        self.dead_binder_acks = self.dead_binder_acks.saturating_add(1);
        for slot in &mut self.death_notifications {
            if matches!(slot, Some(d) if d.cookie == cookie) {
                *slot = None;
                break;
            }
        }
    }

    /// Returns the number of delivered death notifications awaiting acknowledgement.
    pub fn pending_death_count(&self) -> usize {
        self.death_notifications.iter().flatten().count()
    }
}
