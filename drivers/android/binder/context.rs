//! Multi-process `no_std` Binder domain context orchestrating processes, nodes, refs, and death delivery.

use super::abi::{
    BinderFreezeInfo, BinderFrozenStatusInfo, BinderNodeDebugInfo, BinderNodeInfoForRef,
    BinderVersion, BINDER_CURRENT_PROTOCOL_VERSION,
};
use super::allocation::Allocation;
use super::defs::{
    BinderDomain, BinderReturnEvent, BinderTransaction, MAX_BINDER_NODES, MAX_BINDER_PROCS,
    MAX_BINDER_TXNS,
};
use super::error::BinderError;
use super::node::{BinderNode, BinderRef, RefTable};
use super::process::BinderProcState;
use super::ring::RingBuf;
use super::stats::BinderStats;

/// Self-contained multi-process `no_std` engine representing one Binder domain
/// (`binder`, `hwbinder`, or `vndbinder`). Separate instances are strictly isolated.
pub struct BinderContext {
    pub(super) domain: BinderDomain,
    pub(super) context_mgr_node: Option<u32>,
    pub(super) max_threads: u32,
    pub(super) next_node_id: u32,
    pub(super) next_txn_id: u64,
    pub(super) procs: [Option<BinderProcState>; MAX_BINDER_PROCS],
    pub(super) nodes: [Option<BinderNode>; MAX_BINDER_NODES],
    pub(super) refs: RefTable,
    pub(super) txns: RingBuf<BinderTransaction, MAX_BINDER_TXNS>,
    pub(super) stats: BinderStats,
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
            refs: RefTable::new(),
            txns: RingBuf::new(),
            stats: BinderStats::new(),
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
        self.refs.clear();
        self.txns.clear();
        self.stats.reset();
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

    /// Returns a snapshot reference to the cumulative [`BinderStats`] for this domain.
    pub const fn stats(&self) -> &BinderStats {
        &self.stats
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

    /// Increments the open descriptor count for `pid` (registering `pid` if needed)
    /// and returns the new open count.
    pub fn inc_open(&mut self, pid: i32) -> Result<usize, BinderError> {
        let idx = self.ensure_proc(pid)?;
        let count = self.procs[idx]
            .as_mut()
            .ok_or(BinderError::ProcessNotFound)?
            .inc_open();
        Ok(count)
    }

    /// Decrements the open descriptor count for `pid` and returns the remaining count
    /// (`0` if `pid` is not registered or already at `0`).
    pub fn dec_open(&mut self, pid: i32) -> usize {
        self.proc_state_mut(pid)
            .map(BinderProcState::dec_open)
            .unwrap_or(0)
    }

    /// Records (or clears) the scheduler task ID currently blocked waiting for work in `pid`.
    pub fn set_waiter(&mut self, pid: i32, tid: Option<u64>) {
        if let Some(p) = self.proc_state_mut(pid) {
            p.set_waiter(tid);
        }
    }

    /// Refuse the pending command of `sender`, which receives `BR_FAILED_REPLY`.
    /// A refused reply also fails the waiting caller, whose thread is returned.
    pub fn fail_command(&mut self, sender: i32, reply: bool) -> Result<Option<u64>, BinderError> {
        let caller = match self.proc_state_mut(sender) {
            Some(proc) => {
                proc.push_event(BinderReturnEvent::FailedReply)?;
                if reply {
                    proc.pop_reply_waiter()
                } else {
                    None
                }
            }
            None => None,
        };
        let Some(proc) = caller.and_then(|pid| self.proc_state_mut(pid)) else {
            return Ok(None);
        };
        proc.push_event(BinderReturnEvent::FailedReply)?;
        Ok(proc.take_waiter())
    }

    /// Takes and clears the scheduler task ID blocked waiting for work in `pid`, if any.
    pub fn take_waiter(&mut self, pid: i32) -> Option<u64> {
        self.proc_state_mut(pid).and_then(BinderProcState::take_waiter)
    }

    /// Returns `true` if `pid` is registered and has queued `BR_*` return events.
    pub fn has_pending_work(&self, pid: i32) -> bool {
        self.proc_state(pid)
            .is_some_and(BinderProcState::has_pending_work)
    }

    /// Removes per-thread state for `(pid, tid)` (used by `BINDER_THREAD_EXIT`).
    ///
    /// Also clears `waiter_tid` on the process if it matched `tid`.
    pub fn remove_thread(&mut self, pid: i32, tid: u64) -> bool {
        let Some(p) = self.proc_state_mut(pid) else {
            return false;
        };
        let mut removed = false;
        if p.waiter_tid == Some(tid) {
            p.waiter_tid = None;
            removed = true;
        }
        if let Ok(tid_i32) = i32::try_from(tid) {
            if p.remove_thread(tid_i32) {
                removed = true;
            }
        }
        removed
    }

    /// Collects and clears any blocked `waiter_tid`s for `pid` into `wakes` (deduplicated).
    ///
    /// Returns the number of waiter TIDs appended. Callers should wake these TIDs after
    /// releasing any global Binder lock.
    pub fn wake_tids_for_event(&mut self, pid: i32, wakes: &mut [u64]) -> usize {
        let mut len = 0usize;
        if let Some(p) = self.proc_state_mut(pid) {
            if let Some(tid) = p.take_waiter() {
                push_unique_tid(wakes, &mut len, tid);
            }
            for t in p.threads.iter_mut().flatten() {
                if let Some(tid) = t.waiter_tid.take() {
                    push_unique_tid(wakes, &mut len, tid);
                }
            }
        }
        len
    }

    /// Configures the `mmap` transaction arena for `pid`.
    ///
    /// Callers replacing an arena that already holds physical frames should drain them first via
    /// `page_range.take_all_pages(...)` or `page_range.drain_all_pages(...)`.
    pub fn set_mmap_arena(&mut self, pid: i32, base: u64, size: usize) -> Result<(), BinderError> {
        let idx = self.ensure_proc(pid)?;
        if let Some(proc_state) = self.procs[idx].as_mut() {
            proc_state.set_mmap_arena(base, size);
        }
        Ok(())
    }

    /// Allocates a transaction buffer inside `pid`'s `mmap` arena using an explicit
    /// 8-byte-aligned `offsets_offset` computed from `data_size`, and updates stats.
    pub fn alloc_proc_buffer_layout(
        &mut self,
        pid: i32,
        data_size: usize,
        offsets_size: usize,
        buffers_size: usize,
        sender_pid: i32,
        clear_on_free: bool,
    ) -> Result<Allocation, BinderError> {
        let idx = self.proc_index(pid).ok_or(BinderError::ProcessNotFound)?;
        let res = self.procs[idx]
            .as_mut()
            .ok_or(BinderError::ProcessNotFound)?
            .alloc_buffer_layout(data_size, offsets_size, buffers_size, sender_pid, clear_on_free);
        match res {
            Ok(alloc) => {
                let used = self.procs[idx]
                    .as_ref()
                    .map(|p| p.range_alloc.used_bytes())
                    .unwrap_or(0);
                self.stats.record_alloc(used);
                Ok(alloc)
            }
            Err(err) => {
                self.stats.oom_errors = self.stats.oom_errors.saturating_add(1);
                Err(err)
            }
        }
    }

    /// Allocates a transaction buffer inside `pid`'s `mmap` arena and updates stats.
    pub fn alloc_proc_buffer(
        &mut self,
        pid: i32,
        size: usize,
        offsets_size: usize,
        buffers_size: usize,
        sender_pid: i32,
        clear_on_free: bool,
    ) -> Result<Allocation, BinderError> {
        let idx = self.proc_index(pid).ok_or(BinderError::ProcessNotFound)?;
        let res = self.procs[idx]
            .as_mut()
            .ok_or(BinderError::ProcessNotFound)?
            .alloc_buffer(size, offsets_size, buffers_size, sender_pid, clear_on_free);
        match res {
            Ok(alloc) => {
                let used = self.procs[idx]
                    .as_ref()
                    .map(|p| p.range_alloc.used_bytes())
                    .unwrap_or(0);
                self.stats.record_alloc(used);
                Ok(alloc)
            }
            Err(err) => {
                self.stats.oom_errors = self.stats.oom_errors.saturating_add(1);
                Err(err)
            }
        }
    }

    /// Frees a buffer allocation inside `pid`'s `mmap` arena and updates stats.
    pub fn free_proc_buffer(
        &mut self,
        pid: i32,
        user_ptr_or_offset: u64,
    ) -> Result<Allocation, BinderError> {
        let idx = self.proc_index(pid).ok_or(BinderError::ProcessNotFound)?;
        let alloc = self.procs[idx]
            .as_mut()
            .ok_or(BinderError::ProcessNotFound)?
            .free_buffer(user_ptr_or_offset)?;
        self.stats.frees = self.stats.frees.saturating_add(1);
        Ok(alloc)
    }

    /// Frees a buffer allocation inside `pid`'s `mmap` arena, zeroing its backing PMM pages
    /// via `zero_pa_slice(pa, page_off, len)` first when `alloc.clear_on_free` is set,
    /// marks the pages shrinkable, and updates stats.
    pub fn free_proc_buffer_with_zero<Z: FnMut(u64, usize, usize)>(
        &mut self,
        pid: i32,
        user_ptr_or_offset: u64,
        zero_pa_slice: Z,
    ) -> Result<Allocation, BinderError> {
        let idx = self.proc_index(pid).ok_or(BinderError::ProcessNotFound)?;
        let alloc = self.procs[idx]
            .as_mut()
            .ok_or(BinderError::ProcessNotFound)?
            .free_buffer_with_zero(user_ptr_or_offset, zero_pa_slice)?;
        self.stats.frees = self.stats.frees.saturating_add(1);
        Ok(alloc)
    }

    /// Reclaims shrinkable pages in `pid`'s `mmap` arena tracker and returns the reclaimed count.
    pub fn reclaim_proc_pages(&mut self, pid: i32) -> Result<usize, BinderError> {
        let idx = self.proc_index(pid).ok_or(BinderError::ProcessNotFound)?;
        let reclaimed = self.procs[idx]
            .as_mut()
            .ok_or(BinderError::ProcessNotFound)?
            .page_range
            .reclaim_shrinkable();
        Ok(reclaimed)
    }

    /// Freezes or thaws a target process per [`BinderFreezeInfo`].
    pub fn freeze_process(&mut self, info: BinderFreezeInfo) -> Result<(), BinderError> {
        self.freeze_process_with_cookie(info, 0)
    }

    /// Freezes or thaws a target process while associating an opaque cookie.
    pub fn freeze_process_with_cookie(
        &mut self,
        info: BinderFreezeInfo,
        cookie: u64,
    ) -> Result<(), BinderError> {
        let idx = self
            .proc_index(info.pid as i32)
            .ok_or(BinderError::ProcessNotFound)?;
        if let Some(p) = self.procs[idx].as_mut() {
            if info.enable != 0 {
                p.freeze.enable(cookie);
            } else {
                p.freeze.disable();
            }
        }
        Ok(())
    }

    /// Returns the [`BinderFrozenStatusInfo`] snapshot for `pid`.
    pub fn get_frozen_info(&self, pid: u32) -> Result<BinderFrozenStatusInfo, BinderError> {
        let proc_state = self
            .proc_state(pid as i32)
            .ok_or(BinderError::ProcessNotFound)?;
        Ok(proc_state.freeze.frozen_info(pid))
    }

    /// Drains deferred FD closes queued for `pid` by invoking `f(pid, fd)`.
    pub fn drain_deferred_closes<F>(&mut self, pid: i32, f: F) -> Result<usize, BinderError>
    where
        F: FnMut(i32, i32),
    {
        let idx = self.proc_index(pid).ok_or(BinderError::ProcessNotFound)?;
        let drained = self.procs[idx]
            .as_mut()
            .ok_or(BinderError::ProcessNotFound)?
            .drain_deferred_closes(f);
        self.stats.deferred_closes = self.stats.deferred_closes.saturating_add(drained as u64);
        Ok(drained)
    }

    /// Subscribes `subscriber_pid` to `BR_DEAD_BINDER` for `handle` with `cookie`.
    pub fn request_death_notification(
        &mut self,
        subscriber_pid: i32,
        handle: u32,
        cookie: u64,
    ) -> Result<(), BinderError> {
        let target_node_id = if handle == 0 {
            self.context_mgr_node.ok_or(BinderError::NoContextMgr)?
        } else {
            let r = self
                .refs
                .find_mut(subscriber_pid, handle)
                .ok_or(BinderError::InvalidHandle)?;
            r.death_cookie = Some(cookie);
            r.target_node_id
        };
        let node = self
            .nodes
            .iter_mut()
            .flatten()
            .find(|n| n.debug_id == target_node_id)
            .ok_or(BinderError::DeadBinder)?;
        // Register on the node subscriber list if not already present.
        if let Err(BinderError::TableFull) = node.add_death_subscriber(subscriber_pid, cookie) {
            return Err(BinderError::TableFull);
        }
        Ok(())
    }

    /// Cancels a death notification subscription and queues `BR_CLEAR_DEATH_NOTIFICATION_DONE`.
    pub fn clear_death_notification(
        &mut self,
        subscriber_pid: i32,
        handle: u32,
        cookie: u64,
    ) -> Result<(), BinderError> {
        let target_node_id = if handle == 0 {
            self.context_mgr_node.ok_or(BinderError::NoContextMgr)?
        } else {
            let r = self
                .refs
                .find_mut(subscriber_pid, handle)
                .ok_or(BinderError::InvalidHandle)?;
            r.death_cookie = None;
            r.target_node_id
        };
        if let Some(node) = self
            .nodes
            .iter_mut()
            .flatten()
            .find(|n| n.debug_id == target_node_id)
        {
            let _ = node.clear_death_subscriber(subscriber_pid, cookie);
        }
        if let Some(idx) = self.proc_index(subscriber_pid) {
            if let Some(p) = self.procs[idx].as_mut() {
                let _ = p.push_event(BinderReturnEvent::ClearDeathDone(cookie));
            }
        }
        Ok(())
    }

    /// Cancels a death notification subscription, queues `BR_CLEAR_DEATH_NOTIFICATION_DONE`,
    /// and returns the subscriber's cleared `waiter_tid` if one was blocked waiting.
    pub fn clear_death_notification_with_wake(
        &mut self,
        subscriber_pid: i32,
        handle: u32,
        cookie: u64,
    ) -> Result<Option<u64>, BinderError> {
        self.clear_death_notification(subscriber_pid, handle, cookie)?;
        Ok(self.take_waiter(subscriber_pid))
    }

    /// Unregisters a process, removing its owned nodes, refs, and context manager slot if held,
    /// and firing `BR_DEAD_BINDER` to all subscribed living processes.
    pub fn unregister_process(&mut self, pid: i32) -> Result<(), BinderError> {
        let mut no_wakes = [0u64; 0];
        let _ = self.unregister_process_inner::<fn(u64)>(pid, None, &mut no_wakes)?;
        Ok(())
    }

    /// Unregisters `pid` (idempotent if already unregistered), delivers `BR_DEAD_BINDER` to all
    /// subscribed living processes, and collects deduplicated subscriber `waiter_tid`s into
    /// `wakes` so callers can wake them outside the global Binder lock.
    ///
    /// Returns the number of waiter TIDs written into `wakes`.
    pub fn unregister_process_and_collect_wakes(&mut self, pid: i32, wakes: &mut [u64]) -> usize {
        self.unregister_process_inner::<fn(u64)>(pid, None, wakes)
            .map(|(_, woken)| woken)
            .unwrap_or(0)
    }

    /// Unregisters `pid` (idempotent if already unregistered), frees all attached PMM backing
    /// frames via `free_frame(pa)`, delivers `BR_DEAD_BINDER` to all subscribed living processes,
    /// and collects deduplicated subscriber `waiter_tid`s into `wakes`.
    ///
    /// Returns `(pages_freed, wake_count)`.
    pub fn unregister_process_free_pages<F: FnMut(u64)>(
        &mut self,
        pid: i32,
        free_frame: F,
        wakes: &mut [u64],
    ) -> (usize, usize) {
        self.unregister_process_inner(pid, Some(free_frame), wakes)
            .unwrap_or((0, 0))
    }

    fn unregister_process_inner<F: FnMut(u64)>(
        &mut self,
        pid: i32,
        mut free_frame: Option<F>,
        wakes: &mut [u64],
    ) -> Result<(usize, usize), BinderError> {
        let idx = self.proc_index(pid).ok_or(BinderError::ProcessNotFound)?;
        let mut pages_freed = 0usize;
        if let Some(p) = self.procs[idx].as_mut() {
            if let Some(f) = free_frame.take() {
                pages_freed = p.page_range.drain_all_pages(f);
            }
            p.waiter_tid = None;
        }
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

        let mut wakes_len = 0usize;

        // Notify all death subscribers and remove owned nodes.
        for nslot in &mut self.nodes {
            if let Some(node) = nslot.as_mut() {
                if node.owner_pid == pid {
                    let node_id = node.debug_id;
                    let node_subs = node.take_death_subscribers();
                    // Collect unique (subscriber_pid, cookie) deliveries across node and ref lists.
                    for sub in node_subs.into_iter().flatten() {
                        if let Some(listener) = self
                            .procs
                            .iter_mut()
                            .flatten()
                            .find(|p| p.pid == sub.subscriber_pid)
                        {
                            if listener
                                .push_event(BinderReturnEvent::DeadBinder(sub.cookie))
                                .is_ok()
                            {
                                listener.record_pending_death(sub.cookie);
                                self.stats.deaths_delivered =
                                    self.stats.deaths_delivered.saturating_add(1);
                                collect_listener_waiters(listener, wakes, &mut wakes_len);
                            }
                        }
                    }
                    for r in self.refs.iter_mut() {
                        if r.target_node_id == node_id {
                            if let Some(cookie) = r.death_cookie.take() {
                                let already_delivered = node_subs.iter().flatten().any(|s| {
                                    s.subscriber_pid == r.owner_pid && s.cookie == cookie
                                });
                                if !already_delivered {
                                    if let Some(listener) = self
                                        .procs
                                        .iter_mut()
                                        .flatten()
                                        .find(|p| p.pid == r.owner_pid)
                                    {
                                        if listener
                                            .push_event(BinderReturnEvent::DeadBinder(cookie))
                                            .is_ok()
                                        {
                                            listener.record_pending_death(cookie);
                                            self.stats.deaths_delivered =
                                                self.stats.deaths_delivered.saturating_add(1);
                                            collect_listener_waiters(
                                                listener,
                                                wakes,
                                                &mut wakes_len,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    *nslot = None;
                }
            }
        }

        // Remove refs owned by this process (decrementing refcounts on surviving target nodes).
        let mut ref_idx = 0usize;
        while ref_idx < super::defs::MAX_BINDER_REFS {
            if let Some(slot) = self.refs.slot_mut(ref_idx) {
                if let Some(r) = *slot {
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
                        *slot = None;
                    }
                }
            }
            ref_idx += 1;
        }

        Ok((pages_freed, wakes_len))
    }

    /// Returns `true` if `pid` is registered in this Binder domain.
    pub fn is_process_registered(&self, pid: i32) -> bool {
        self.proc_index(pid).is_some()
    }

    /// Returns a shared reference to the [`BinderProcState`] for `pid`, if registered.
    pub fn proc_state(&self, pid: i32) -> Option<&BinderProcState> {
        self.procs.iter().flatten().find(|p| p.pid == pid)
    }

    /// Returns a mutable reference to the [`BinderProcState`] for `pid`, if registered.
    pub fn proc_state_mut(&mut self, pid: i32) -> Option<&mut BinderProcState> {
        self.procs.iter_mut().flatten().find(|p| p.pid == pid)
    }

    /// Returns the number of registered processes in this domain.
    pub fn proc_count(&self) -> usize {
        self.procs.iter().flatten().count()
    }

    /// Returns the number of live Binder nodes in this domain.
    pub fn node_count(&self) -> usize {
        self.nodes.iter().flatten().count()
    }

    /// Returns the number of live client handle references in this domain.
    pub fn ref_count(&self) -> usize {
        self.refs.count()
    }

    /// Iterates over all registered processes in this domain.
    pub fn proc_states(&self) -> impl Iterator<Item = &BinderProcState> {
        self.procs.iter().flatten()
    }

    /// Iterates over all live nodes in this domain.
    pub fn nodes(&self) -> impl Iterator<Item = &BinderNode> {
        self.nodes.iter().flatten()
    }

    /// Iterates over all live handle references in this domain.
    pub fn refs(&self) -> impl Iterator<Item = &BinderRef> {
        self.refs.iter()
    }

    pub(super) fn proc_index(&self, pid: i32) -> Option<usize> {
        self.procs
            .iter()
            .position(|opt| matches!(opt, Some(p) if p.pid == pid))
    }

    pub(super) fn ensure_proc(&mut self, pid: i32) -> Result<usize, BinderError> {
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
        self.next_node_id = self.next_node_id.saturating_add(1);
        *slot = Some(BinderNode::new(id, owner_pid, ptr, cookie, flags));
        Ok(id)
    }

    pub(super) fn find_or_create_node(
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
        if let Some(existing) = self.refs.find_by_target_mut(owner_pid, target_node_id) {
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
        let handle = if let Some(p) = self.procs[proc_idx].as_mut() {
            let h = p.next_handle;
            p.next_handle = p.next_handle.saturating_add(1).max(1);
            h
        } else {
            return Err(BinderError::ProcessNotFound);
        };
        self.refs.insert(BinderRef {
            handle,
            owner_pid,
            target_node_id,
            strong_refs: 1,
            weak_refs: 0,
            death_cookie: None,
        })?;
        if let Some(node) = self
            .nodes
            .iter_mut()
            .flatten()
            .find(|n| n.debug_id == target_node_id)
        {
            node.strong_refs = node.strong_refs.saturating_add(1);
        }
        Ok(handle)
    }

    /// Resolves `handle` in `owner_pid`'s handle table to its target [`BinderNode`].
    pub fn resolve_handle(&self, owner_pid: i32, handle: u32) -> Result<BinderNode, BinderError> {
        let target_id = if handle == 0 {
            self.context_mgr_node.ok_or(BinderError::NoContextMgr)?
        } else {
            self.refs
                .find(owner_pid, handle)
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
                .find_mut(owner_pid, handle)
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
            .find_index(owner_pid, handle)
            .ok_or(BinderError::InvalidHandle)?;
        let (target_id, drop_ref) = if let Some(Some(r)) = self.refs.slot_mut(idx) {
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
            let _ = self.refs.take(idx);
        }
        Ok(())
    }

    /// Returns [`BinderNodeDebugInfo`] for a node matching `(ptr, cookie)`.
    pub fn node_debug_info(&self, ptr: u64, cookie: u64) -> Option<BinderNodeDebugInfo> {
        self.nodes
            .iter()
            .flatten()
            .find(|n| n.ptr == ptr && n.cookie == cookie)
            .map(|n| BinderNodeDebugInfo {
                ptr: n.ptr,
                cookie: n.cookie,
                has_strong_ref: u32::from(n.strong_refs > 0),
                has_weak_ref: u32::from(n.weak_refs > 0),
            })
    }

    /// Returns [`BinderNodeInfoForRef`] for `handle` owned by `owner_pid`.
    pub fn node_info_for_ref(
        &self,
        owner_pid: i32,
        handle: u32,
    ) -> Option<BinderNodeInfoForRef> {
        let node = self.resolve_handle(owner_pid, handle).ok()?;
        Some(BinderNodeInfoForRef {
            handle,
            strong_count: node.strong_refs,
            weak_count: node.weak_refs,
            reserved1: 0,
            reserved2: 0,
            reserved3: 0,
        })
    }
}

fn push_unique_tid(wakes: &mut [u64], len: &mut usize, tid: u64) {
    if wakes[..*len].contains(&tid) {
        return;
    }
    if *len < wakes.len() {
        wakes[*len] = tid;
        *len += 1;
    }
}

fn collect_listener_waiters(listener: &mut BinderProcState, wakes: &mut [u64], len: &mut usize) {
    if let Some(tid) = listener.take_waiter() {
        push_unique_tid(wakes, len, tid);
    }
    for t in listener.threads.iter_mut().flatten() {
        if let Some(tid) = t.waiter_tid.take() {
            push_unique_tid(wakes, len, tid);
        }
    }
}
