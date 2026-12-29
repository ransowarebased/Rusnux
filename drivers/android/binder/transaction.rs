//! Transaction dispatch, object/FD translation, scatter-gather support, and `BINDER_WRITE_READ`.

use super::abi::{
    BinderFdArrayObject, BinderFdObject, BinderHandleCookie, BinderTransactionData,
    BinderTransactionDataSg, FlatBinderObject, BC_ACQUIRE, BC_CLEAR_DEATH_NOTIFICATION,
    BC_DEAD_BINDER_DONE, BC_DECREFS, BC_ENTER_LOOPER, BC_EXIT_LOOPER, BC_FREE_BUFFER, BC_INCREFS,
    BC_REGISTER_LOOPER, BC_RELEASE, BC_REPLY, BC_REPLY_SG, BC_REQUEST_DEATH_NOTIFICATION,
    BC_TRANSACTION, BC_TRANSACTION_SG, BINDER_TYPE_BINDER, BINDER_TYPE_FD, BINDER_TYPE_FDA,
    BINDER_TYPE_HANDLE, BINDER_TYPE_PTR, BINDER_TYPE_WEAK_BINDER, BINDER_TYPE_WEAK_HANDLE,
    BR_CLEAR_DEATH_NOTIFICATION_DONE, BR_DEAD_BINDER, BR_DEAD_REPLY, BR_FAILED_REPLY,
    BR_FROZEN_REPLY, BR_NOOP, BR_REPLY, BR_TRANSACTION, BR_TRANSACTION_COMPLETE, TF_CLEAR_BUF,
    TF_ONE_WAY,
};
use super::context::BinderContext;
use super::defs::{
    read_u32_checked, read_u64_checked, read_unaligned_le, write_txn_data_le, BinderReturnEvent,
    BinderTransaction,
};
use super::error::BinderError;

impl BinderContext {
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

    /// Translates a `BINDER_TYPE_FD` object from `from_pid` into `to_pid` using a caller-supplied
    /// descriptor duplication hook `dup_fd(from_pid, src_fd) -> Result<dst_fd, BinderError>`.
    ///
    /// Keeps Binder completely decoupled from `fs/` while recording the duplicated FD in
    /// `to_pid`'s deferred-close queue.
    pub fn translate_fd_object<F>(
        &mut self,
        from_pid: i32,
        to_pid: i32,
        obj: &mut BinderFdObject,
        mut dup_fd: F,
    ) -> Result<i32, BinderError>
    where
        F: FnMut(i32, i32) -> Result<i32, BinderError>,
    {
        if obj.hdr.obj_type != BINDER_TYPE_FD {
            return Err(BinderError::InvalidHandle);
        }
        let to_idx = self.ensure_proc(to_pid)?;
        let src_fd = obj.fd as i32;
        if src_fd < 0 {
            return Err(BinderError::InvalidHandle);
        }
        let dst_fd = dup_fd(from_pid, src_fd)?;
        if dst_fd < 0 {
            return Err(BinderError::InvalidHandle);
        }
        if let Some(target_proc) = self.procs[to_idx].as_mut() {
            target_proc.deferred_closes.enqueue(to_pid, dst_fd)?;
        }
        obj.fd = dst_fd as u32;
        Ok(dst_fd)
    }

    /// Translates a `BINDER_TYPE_FDA` file descriptor array into `to_pid` using `dup_fd`.
    ///
    /// Each element in `fds` is replaced in-place with the duplicated descriptor and queued for
    /// deferred close in `to_pid`.
    pub fn translate_fd_array<F>(
        &mut self,
        from_pid: i32,
        to_pid: i32,
        fda: &BinderFdArrayObject,
        fds: &mut [i32],
        mut dup_fd: F,
    ) -> Result<usize, BinderError>
    where
        F: FnMut(i32, i32) -> Result<i32, BinderError>,
    {
        if fda.hdr.obj_type != BINDER_TYPE_FDA {
            return Err(BinderError::InvalidHandle);
        }
        if fda.num_fds != fds.len() as u64 {
            return Err(BinderError::BufferTooSmall);
        }
        let to_idx = self.ensure_proc(to_pid)?;
        let mut translated = 0usize;
        for fd_slot in fds.iter_mut() {
            let src_fd = *fd_slot;
            if src_fd < 0 {
                return Err(BinderError::InvalidHandle);
            }
            let dst_fd = dup_fd(from_pid, src_fd)?;
            if dst_fd < 0 {
                return Err(BinderError::InvalidHandle);
            }
            if let Some(target_proc) = self.procs[to_idx].as_mut() {
                target_proc.deferred_closes.enqueue(to_pid, dst_fd)?;
            }
            *fd_slot = dst_fd;
            translated += 1;
        }
        Ok(translated)
    }

    /// Submits a `BC_TRANSACTION` from `from_pid` to the resolved target handle owner,
    /// enqueuing `BR_TRANSACTION_COMPLETE` in `from_pid` and `BR_TRANSACTION` in target inbox.
    ///
    /// Frozen targets reject synchronous calls with [`BinderError::Frozen`] (and enqueue
    /// `BR_FROZEN_REPLY` for the caller), while queuing one-way calls with `async_recv = true`.
    pub fn send_transaction(
        &mut self,
        from_pid: i32,
        from_euid: u32,
        data: BinderTransactionData,
        objs: Option<&mut [FlatBinderObject]>,
    ) -> Result<u64, BinderError> {
        self.send_transaction_inner(from_pid, from_euid, data, 0, objs, false)
    }

    /// Submits a scatter-gather `BC_TRANSACTION_SG` from `from_pid`.
    pub fn send_transaction_sg(
        &mut self,
        from_pid: i32,
        from_euid: u32,
        sg: BinderTransactionDataSg,
        objs: Option<&mut [FlatBinderObject]>,
    ) -> Result<u64, BinderError> {
        self.send_transaction_inner(
            from_pid,
            from_euid,
            sg.transaction_data,
            sg.buffers_size,
            objs,
            true,
        )
    }

    fn send_transaction_inner(
        &mut self,
        from_pid: i32,
        from_euid: u32,
        mut data: BinderTransactionData,
        buffers_size: u64,
        objs: Option<&mut [FlatBinderObject]>,
        is_sg: bool,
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
        let is_oneway = (data.flags & TF_ONE_WAY) != 0;

        // Enforce freeze policy before mutating handle tables or allocating buffers.
        let target_frozen = self.procs[to_idx]
            .as_ref()
            .is_some_and(|p| p.freeze.frozen);
        if target_frozen {
            if !is_oneway {
                if let Some(tp) = self.procs[to_idx].as_mut() {
                    tp.freeze.record_sync_attempt();
                }
                if let Some(fp) = self.procs[from_idx].as_mut() {
                    let _ = fp.push_event(BinderReturnEvent::FrozenReply);
                }
                self.stats.frozen_rejects = self.stats.frozen_rejects.saturating_add(1);
                return Err(BinderError::Frozen);
            }
            if let Some(tp) = self.procs[to_idx].as_mut() {
                tp.freeze.record_async_queued();
            }
            self.stats.frozen_async_queued = self.stats.frozen_async_queued.saturating_add(1);
        }

        // If target has a configured mmap arena, allocate an incoming buffer automatically.
        let alloc_bytes = data
            .data_size
            .saturating_add(data.offsets_size)
            .saturating_add(buffers_size);
        let has_arena = self.procs[to_idx]
            .as_ref()
            .is_some_and(|p| p.range_alloc.arena_size() > 0);
        if has_arena && alloc_bytes > 0 {
            let alloc = self.alloc_proc_buffer(
                to_pid,
                alloc_bytes as usize,
                data.offsets_size as usize,
                buffers_size as usize,
                from_pid,
                (data.flags & TF_CLEAR_BUF) != 0,
            )?;
            data.data_buffer = alloc.user_ptr;
            if data.offsets_size > 0 {
                data.data_offsets = alloc.user_ptr.saturating_add(alloc.data_size() as u64);
            }
        }

        if let Some(slice) = objs {
            self.translate_objects_slice(from_pid, to_pid, slice)?;
        }

        data.target = target_node.ptr;
        data.cookie = target_node.cookie;
        data.sender_pid = from_pid;
        data.sender_euid = from_euid;

        let txn_id = self.next_txn_id;
        self.next_txn_id = self.next_txn_id.saturating_add(1);

        if is_oneway {
            if let Some(node) = self
                .nodes
                .iter_mut()
                .flatten()
                .find(|n| n.debug_id == target_node.debug_id)
            {
                node.has_async_txn = true;
            }
        } else if let Some(target_proc) = self.procs[to_idx].as_mut() {
            target_proc.push_reply_waiter(from_pid)?;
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

        self.stats.txns = self.stats.txns.saturating_add(1);
        if is_oneway {
            self.stats.oneway = self.stats.oneway.saturating_add(1);
        }
        if is_sg {
            self.stats.sg_txns = self.stats.sg_txns.saturating_add(1);
        }
        Ok(txn_id)
    }

    /// Submits a `BC_REPLY` from `server_pid` back to the caller popped from `reply_waiters`,
    /// enqueuing `BR_TRANSACTION_COMPLETE` in `server_pid` and `BR_REPLY` in caller inbox.
    pub fn send_reply(
        &mut self,
        server_pid: i32,
        server_euid: u32,
        data: BinderTransactionData,
        objs: Option<&mut [FlatBinderObject]>,
    ) -> Result<u64, BinderError> {
        self.send_reply_inner(server_pid, server_euid, data, 0, objs, false)
    }

    /// Submits a scatter-gather `BC_REPLY_SG` from `server_pid`.
    pub fn send_reply_sg(
        &mut self,
        server_pid: i32,
        server_euid: u32,
        sg: BinderTransactionDataSg,
        objs: Option<&mut [FlatBinderObject]>,
    ) -> Result<u64, BinderError> {
        self.send_reply_inner(
            server_pid,
            server_euid,
            sg.transaction_data,
            sg.buffers_size,
            objs,
            true,
        )
    }

    fn send_reply_inner(
        &mut self,
        server_pid: i32,
        server_euid: u32,
        mut data: BinderTransactionData,
        buffers_size: u64,
        objs: Option<&mut [FlatBinderObject]>,
        is_sg: bool,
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

        let alloc_bytes = data
            .data_size
            .saturating_add(data.offsets_size)
            .saturating_add(buffers_size);
        let has_arena = self.procs[caller_idx]
            .as_ref()
            .is_some_and(|p| p.range_alloc.arena_size() > 0);
        if has_arena && alloc_bytes > 0 {
            let alloc = self.alloc_proc_buffer(
                caller_pid,
                alloc_bytes as usize,
                data.offsets_size as usize,
                buffers_size as usize,
                server_pid,
                (data.flags & TF_CLEAR_BUF) != 0,
            )?;
            data.data_buffer = alloc.user_ptr;
            if data.offsets_size > 0 {
                data.data_offsets = alloc.user_ptr.saturating_add(alloc.data_size() as u64);
            }
        }

        if let Some(slice) = objs {
            self.translate_objects_slice(server_pid, caller_pid, slice)?;
        }

        data.sender_pid = server_pid;
        data.sender_euid = server_euid;

        let txn_id = self.next_txn_id;
        self.next_txn_id = self.next_txn_id.saturating_add(1);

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

        self.stats.replies = self.stats.replies.saturating_add(1);
        if is_sg {
            self.stats.sg_txns = self.stats.sg_txns.saturating_add(1);
        }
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
        self.next_txn_id = self.next_txn_id.saturating_add(1);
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
            let cmd = read_u32_checked(write_buf, &mut wpos)?;
            match cmd {
                BC_TRANSACTION => {
                    let sz = core::mem::size_of::<BinderTransactionData>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let txn =
                        read_unaligned_le::<BinderTransactionData>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    self.send_transaction(pid, euid, txn, None)?;
                }
                BC_TRANSACTION_SG => {
                    let sz = core::mem::size_of::<BinderTransactionDataSg>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let sg =
                        read_unaligned_le::<BinderTransactionDataSg>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    self.send_transaction_sg(pid, euid, sg, None)?;
                }
                BC_REPLY => {
                    let sz = core::mem::size_of::<BinderTransactionData>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let txn =
                        read_unaligned_le::<BinderTransactionData>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    self.send_reply(pid, euid, txn, None)?;
                }
                BC_REPLY_SG => {
                    let sz = core::mem::size_of::<BinderTransactionDataSg>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let sg =
                        read_unaligned_le::<BinderTransactionDataSg>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    self.send_reply_sg(pid, euid, sg, None)?;
                }
                BC_FREE_BUFFER => {
                    let ptr = read_u64_checked(write_buf, &mut wpos)?;
                    let has_tracked = self.procs[proc_idx]
                        .as_ref()
                        .is_some_and(|p| p.find_allocation(ptr).is_some());
                    if has_tracked {
                        let _ = self.free_proc_buffer(pid, ptr)?;
                    } else if let Some(p) = self.procs[proc_idx].as_mut() {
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
                    let cookie = read_u64_checked(write_buf, &mut wpos)?;
                    if let Some(p) = self.procs[proc_idx].as_mut() {
                        p.ack_death(cookie);
                    }
                }
                BC_REQUEST_DEATH_NOTIFICATION => {
                    let sz = core::mem::size_of::<BinderHandleCookie>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let hc = read_unaligned_le::<BinderHandleCookie>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    self.request_death_notification(pid, hc.handle, hc.cookie)?;
                }
                BC_CLEAR_DEATH_NOTIFICATION => {
                    let sz = core::mem::size_of::<BinderHandleCookie>();
                    if wpos + sz > write_buf.len() {
                        return Err(BinderError::BufferTooSmall);
                    }
                    let hc = read_unaligned_le::<BinderHandleCookie>(&write_buf[wpos..wpos + sz]);
                    wpos += sz;
                    self.clear_death_notification(pid, hc.handle, hc.cookie)?;
                }
                _ => return Err(BinderError::InvalidCommand),
            }
        }

        // Encode queued return events into `read_buf`, preserving FIFO order on truncation.
        let mut rpos = 0usize;
        while let Some(ev) = self.procs[proc_idx].as_mut().and_then(|p| p.pop_event()) {
            let needed = match ev {
                BinderReturnEvent::Noop
                | BinderReturnEvent::TransactionComplete
                | BinderReturnEvent::DeadReply
                | BinderReturnEvent::FailedReply
                | BinderReturnEvent::FrozenReply => 4,
                BinderReturnEvent::Transaction(_) | BinderReturnEvent::Reply(_) => {
                    4 + core::mem::size_of::<BinderTransactionData>()
                }
                BinderReturnEvent::DeadBinder(_) | BinderReturnEvent::ClearDeathDone(_) => 12,
            };
            if rpos + needed > read_buf.len() {
                if let Some(p) = self.procs[proc_idx].as_mut() {
                    let _ = p.push_event_front(ev);
                }
                break;
            }
            match ev {
                BinderReturnEvent::Noop => {
                    read_buf[rpos..rpos + 4].copy_from_slice(&BR_NOOP.to_le_bytes());
                    rpos += 4;
                }
                BinderReturnEvent::TransactionComplete => {
                    read_buf[rpos..rpos + 4]
                        .copy_from_slice(&BR_TRANSACTION_COMPLETE.to_le_bytes());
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
                BinderReturnEvent::FrozenReply => {
                    read_buf[rpos..rpos + 4].copy_from_slice(&BR_FROZEN_REPLY.to_le_bytes());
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
