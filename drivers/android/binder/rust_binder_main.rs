//! Open file operations, ioctls, and global registry for Android Binder (`binderfs`).

use super::{
    BinderContext, BinderDomain, BinderError, BinderFdObject, BinderFreezeInfo,
    BinderFrozenStatusInfo, BinderHandleCookie, BinderObjectHeader, BinderTransactionData,
    BinderTransactionDataSg, BinderVersion, BinderWriteRead, BinderfsDevice, BinderfsTable,
    FlatBinderObject, BC_ACQUIRE, BC_CLEAR_DEATH_NOTIFICATION, BC_DEAD_BINDER_DONE, BC_DECREFS,
    BC_ENTER_LOOPER, BC_EXIT_LOOPER, BC_FREE_BUFFER, BC_INCREFS, BC_REGISTER_LOOPER, BC_RELEASE,
    BC_REPLY, BC_REPLY_SG, BC_REQUEST_DEATH_NOTIFICATION, BC_TRANSACTION, BC_TRANSACTION_SG,
    BINDER_CTL_ADD, BINDER_FREEZE, BINDER_GET_FROZEN_INFO, BINDER_SET_CONTEXT_MGR,
    BINDER_SET_CONTEXT_MGR_EXT, BINDER_SET_MAX_THREADS, BINDER_THREAD_EXIT, BINDER_TYPE_FD,
    BINDER_VERSION, BINDER_WRITE_READ, MAX_BINDERFS_INSTANCES, MAX_TRACKED_PAGES, PAGE_SIZE,
};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_linux::fs::{File, FileContext, FileOperations, MmapRequest};
use rusnux_locking::IrqSafeSpinLock;
use rusnux_mm::pmm::{pmm_alloc_frame_reclaim, pmm_free_frame};
use rusnux_mm::vmm::{VmArea, VmKind, VmProt};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::{MmapProt, Stat};

/// Total number of global Binder instances (`0=binder`, `1=hwbinder`, `2=vndbinder`, `3..16` dynamic).
pub const MAX_BINDER_INSTANCES: usize = MAX_BINDERFS_INSTANCES;
const MAX_WAKE_BATCH: usize = 32;
const MAX_BINDER_RW_BUF: usize = 4096;
const MAX_BINDER_OFFSETS_BYTES: usize = 64 * 8;
const MAX_BINDER_ARENA_COPY: usize = MAX_TRACKED_PAGES * PAGE_SIZE;

/// Kernel operations required by [`BinderFile`] and Binder runtime entry points.
pub trait BinderHost: FileContext<VmArea = VmArea> {
    /// Calling process TGID (`pid`).
    fn pid(&self) -> i32;
    /// Calling thread ID (`tid`).
    fn tid(&self) -> u64;
    /// Calling process effective UID.
    fn euid(&self) -> u32;
    /// Whether blocking calls should unwind back to the scheduler.
    fn unwind_on_exit(&self) -> bool;
    /// Increments open count/registers a new descriptor in the calling task.
    fn fd_install(&mut self, file: Arc<File<Self>>, fd_flags: i32) -> Result<i32, Errno>;
    /// Looks up an open file by descriptor number.
    fn fget(&self, fd: i32) -> Result<Arc<File<Self>>, Errno>;
    /// Closes a pre-duplicated descriptor that was not consumed.
    fn close_fd(&mut self, fd: i32) -> Result<(), Errno>;
    /// Copies raw bytes from user memory into `dst`.
    fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno>;
    /// Copies raw bytes from `src` into user memory.
    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno>;
    /// Zeroes a freshly allocated 4 KiB physical RAM frame.
    fn zero_phys_page(&self, pa: u64);
    /// Zeroes `[off, off + len)` inside a 4 KiB physical RAM frame.
    fn zero_phys_range(&self, pa: u64, off: usize, len: usize);
    /// Copies from a 4 KiB physical RAM frame at `off` into `dst`.
    fn copy_from_phys_page(&self, pa: u64, off: usize, dst: &mut [u8]);
    /// Copies `src` into a 4 KiB physical RAM frame at `off`.
    fn copy_to_phys_page(&self, pa: u64, off: usize, src: &[u8]);
    /// Returns read-only EL0 page flags for mapping the Binder arena.
    fn binder_page_flags(&self) -> Self::PageFlags;
    /// Maps one shared physical frame into user virtual memory.
    fn map_shared_page(
        &self,
        page_va: usize,
        pa: usize,
        flags: &Self::PageFlags,
    ) -> Result<(), Errno>;
    /// Completes a batch of shared page mappings (cache/TLB maintenance).
    fn finish_shared_map(&self, executable: bool);
    /// Publishes a dynamically added `/dev/binderfs/<name>` device node.
    fn publish_binder_device(&self, name: &str, major: u32, minor: u32);
    /// Wakes a thread waiting on `instance_id`.
    fn wake_binder_waiters(&self, instance_id: u32, tid: u64);
    /// Returns `true` if the calling thread has an unmasked pending signal.
    fn has_unmasked_pending(&self) -> bool;
    /// Requests blocking on `instance_id` until woken or signalled.
    fn block_on_binder(&self, instance_id: u32);
    /// Returns `true` when MAC policy enforcement is active.
    fn mac_active(&self) -> bool;
    /// Resolves the SELinux SID for `target_pid` (or the kernel SID if unknown).
    fn target_task_sid(&self, target_pid: i32) -> u32;
    /// Authorizes `BINDER_SET_CONTEXT_MGR`.
    fn mac_binder_context_mgr(&mut self) -> Result<(), Errno>;
    /// Authorizes a single Binder transaction or reply.
    fn mac_binder_transaction(
        &mut self,
        target: u32,
        call: bool,
        transfer: bool,
        fds: &[i32],
    ) -> Result<(), Errno>;
    /// Returns the SELinux `(sid, class)` for `path`, if MAC is active.
    fn path_security(
        &mut self,
        path: &str,
        follow: bool,
    ) -> Result<Option<(u32, &'static str)>, Errno>;
}

fn read_user_val<C: BinderHost, T: Copy + Default>(cx: &C, addr: usize) -> Result<T, Errno> {
    let mut val = T::default();
    // SAFETY: `val` is a `#[repr(C)]` POD value whose bytes are overwritten by
    // `copy_from_user` before returning `Ok(val)`.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut(core::ptr::from_mut(&mut val).cast::<u8>(), size_of::<T>())
    };
    cx.copy_from_user(addr, bytes)?;
    Ok(val)
}

fn write_user_val<C: BinderHost, T: Copy>(cx: &C, addr: usize, val: T) -> Result<(), Errno> {
    // SAFETY: `val` is a live `#[repr(C)]` POD value on the stack.
    let bytes = unsafe {
        core::slice::from_raw_parts(core::ptr::from_ref(&val).cast::<u8>(), size_of::<T>())
    };
    cx.copy_to_user(addr, bytes)
}

struct BinderGlobal {
    table: BinderfsTable<MAX_BINDER_INSTANCES>,
    contexts: [Option<Box<BinderContext>>; MAX_BINDER_INSTANCES],
    /// Maps dynamic slot `idx` (`3..MAX_BINDER_INSTANCES`) to its `BinderfsTable` entry ID (`0` if free).
    table_ids: [u32; MAX_BINDER_INSTANCES],
}

impl BinderGlobal {
    const fn new() -> Self {
        Self {
            table: BinderfsTable::new(),
            contexts: [const { None }; MAX_BINDER_INSTANCES],
            table_ids: [0; MAX_BINDER_INSTANCES],
        }
    }

    fn domain_for_static(idx: usize) -> Option<BinderDomain> {
        match idx {
            0 => Some(BinderDomain::Binder),
            1 => Some(BinderDomain::HwBinder),
            2 => Some(BinderDomain::VndBinder),
            _ => None,
        }
    }

    fn ctx_mut(&mut self, instance_id: u32) -> Result<&mut BinderContext, Errno> {
        let idx = instance_id as usize;
        if idx >= MAX_BINDER_INSTANCES {
            return Err(Errno::EBADF);
        }
        if let Some(domain) = Self::domain_for_static(idx) {
            Ok(self.contexts[idx].get_or_insert_with(|| Box::new(BinderContext::new(domain))))
        } else {
            self.contexts[idx].as_deref_mut().ok_or(Errno::EBADF)
        }
    }
}

static BINDER_GLOBAL: IrqSafeSpinLock<BinderGlobal> = IrqSafeSpinLock::new(BinderGlobal::new());

/// Maps a [`BinderError`] to its Linux `errno`.
pub fn binder_to_errno(err: BinderError) -> Errno {
    match err {
        BinderError::AlreadyHasContextMgr => Errno::EBUSY,
        BinderError::NoContextMgr => Errno::ENOENT,
        BinderError::ProcessNotFound => Errno::ESRCH,
        BinderError::ProcessAlreadyExists | BinderError::AlreadyExists => Errno::EEXIST,
        BinderError::TableFull | BinderError::QueueFull | BinderError::InstanceLimit => {
            Errno::ENOMEM
        }
        BinderError::QueueEmpty => Errno::EAGAIN,
        BinderError::DeadObject | BinderError::DeadBinder => Errno::EPIPE,
        BinderError::Frozen => Errno::EAGAIN,
        BinderError::FdLimit => Errno::EMFILE,
        BinderError::InvalidHandle
        | BinderError::InvalidCommand
        | BinderError::BufferTooSmall
        | BinderError::NodeNotFound
        | BinderError::MaxThreadsInvalid
        | BinderError::NoPendingReply
        | BinderError::BufferOutOfBounds
        | BinderError::DoubleFree
        | BinderError::InvalidAllocation => Errno::EINVAL,
    }
}

/// Resolves a Binder device path to its global instance ID (`0..MAX_BINDER_INSTANCES`).
///
/// Accepts `/dev/{binder,hwbinder,vndbinder}`, `/dev/binderfs/{binder,hwbinder,vndbinder}`,
/// and any dynamically registered `/dev/binderfs/<name>` created via `BINDER_CTL_ADD`.
pub fn binder_lookup_instance(path: &str) -> Option<u32> {
    match path {
        "/dev/binder" | "/dev/binderfs/binder" => return Some(0),
        "/dev/hwbinder" | "/dev/binderfs/hwbinder" => return Some(1),
        "/dev/vndbinder" | "/dev/binderfs/vndbinder" => return Some(2),
        _ => {}
    }
    let name = path.strip_prefix("/dev/binderfs/")?;
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let g = BINDER_GLOBAL.lock();
    let (table_id, _, _) = g.table.lookup_by_name(name)?;
    for idx in 3..MAX_BINDER_INSTANCES {
        if g.table_ids[idx] == table_id && g.contexts[idx].is_some() {
            return Some(idx as u32);
        }
    }
    None
}

/// Executes `f` against the global [`BinderContext`] for `instance_id`.
///
/// Callers must NEVER invoke FD-table mutations, scheduler wakes, `pmm_free_frame`,
/// or `uaccess` inside `f`.
pub fn with_binder_ctx<R, F: FnOnce(&mut BinderContext) -> R>(
    instance_id: u32,
    f: F,
) -> Result<R, Errno> {
    let mut g = BINDER_GLOBAL.lock();
    let ctx = g.ctx_mut(instance_id)?;
    Ok(f(ctx))
}

/// Registers `(pid, euid)` (if not already present) and increments `pid`'s open count.
pub fn binder_open_instance(instance_id: u32, pid: i32, euid: u32) -> Result<(), Errno> {
    with_binder_ctx(instance_id, |ctx| {
        match ctx.register_process_with_euid(pid, euid) {
            Ok(()) | Err(BinderError::ProcessAlreadyExists) => {}
            Err(e) => return Err(binder_to_errno(e)),
        }
        ctx.inc_open(pid).map(|_| ()).map_err(binder_to_errno)
    })?
}

/// Decrements `pid`'s open count on `instance_id`; if it drops to `0`, unregisters `pid`,
/// frees all backing PMM frames, and wakes all `BR_DEAD_BINDER` subscribers **outside** the lock.
pub fn binder_dec_open_and_maybe_unregister(
    instance_id: u32,
    pid: i32,
    mut wake_fn: impl FnMut(u32, u64),
) {
    let mut freed_pas = Vec::new();
    let mut wakes = [0u64; MAX_WAKE_BATCH];
    let mut wake_count = 0usize;
    {
        let mut g = BINDER_GLOBAL.lock();
        let idx = instance_id as usize;
        if idx >= MAX_BINDER_INSTANCES {
            return;
        }
        if let Some(ctx) = g.contexts[idx].as_deref_mut() {
            if ctx.dec_open(pid) == 0 {
                let (_, woken) =
                    ctx.unregister_process_free_pages(pid, |pa| freed_pas.push(pa), &mut wakes);
                wake_count = woken;
            }
        }
    }
    for pa in freed_pas {
        let _ = pmm_free_frame(pa);
    }
    for &tid in &wakes[..wake_count] {
        wake_fn(instance_id, tid);
    }
}

/// Drains and frees all PMM arena pages attached to `pid` on `instance_id` outside the lock.
pub fn binder_free_arena_pages(instance_id: u32, pid: i32) {
    let mut freed_pas = Vec::new();
    {
        let mut g = BINDER_GLOBAL.lock();
        let idx = instance_id as usize;
        if idx >= MAX_BINDER_INSTANCES {
            return;
        }
        if let Some(ctx) = g.contexts[idx].as_deref_mut() {
            if let Some(proc_state) = ctx.proc_state_mut(pid) {
                let _ = proc_state
                    .page_range
                    .drain_all_pages(|pa| freed_pas.push(pa));
            }
        }
    }
    for pa in freed_pas {
        let _ = pmm_free_frame(pa);
    }
}

/// Idempotently unregisters `pid` from every global Binder instance (called on `exit` and safe
/// alongside last `close`), frees all backing PMM frames, delivers `BR_DEAD_BINDER` to every
/// subscriber, and wakes every subscriber `waiter_tid` **outside** the global Binder lock.
pub fn binder_unregister_pid_all_with(pid: i32, mut wake_fn: impl FnMut(u32, u64)) {
    let mut freed_pas = Vec::new();
    let mut to_wake: Vec<(u32, u64)> = Vec::new();
    {
        let mut g = BINDER_GLOBAL.lock();
        for (idx, slot) in g.contexts.iter_mut().enumerate() {
            if let Some(ctx) = slot.as_deref_mut() {
                let mut wakes = [0u64; MAX_WAKE_BATCH];
                let (_, woken) =
                    ctx.unregister_process_free_pages(pid, |pa| freed_pas.push(pa), &mut wakes);
                for &tid in &wakes[..woken] {
                    to_wake.push((idx as u32, tid));
                }
            }
        }
    }
    for pa in freed_pas {
        let _ = pmm_free_frame(pa);
    }
    for (instance_id, tid) in to_wake {
        wake_fn(instance_id, tid);
    }
}

/// Handles `BINDER_CTL_ADD` against the global `binderfs` table and allocates a fresh
/// [`BinderContext`] slot (`3..MAX_BINDER_INSTANCES`).
pub fn binder_ctl_add_global(
    dev: &mut BinderfsDevice,
    publish: impl FnOnce(&str, u32, u32),
) -> Result<u32, Errno> {
    let end = dev
        .name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(dev.name.len());
    let name = core::str::from_utf8(&dev.name[..end]).map_err(|_| Errno::EINVAL)?;
    let name = String::from(name);
    if matches!(name.as_str(), "binder" | "hwbinder" | "vndbinder") {
        return Err(Errno::EEXIST);
    }
    let mut g = BINDER_GLOBAL.lock();
    let slot_idx = (3..MAX_BINDER_INSTANCES)
        .find(|&i| g.contexts[i].is_none())
        .ok_or(Errno::ENOMEM)?;
    let table_id = g.table.ctl_add_device(dev).map_err(binder_to_errno)?;
    g.table_ids[slot_idx] = table_id;
    g.contexts[slot_idx] = Some(Box::new(BinderContext::new(BinderDomain::Binder)));
    drop(g);
    publish(&name, dev.major.into(), dev.minor.into());
    Ok(slot_idx as u32)
}

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(u64::from_le_bytes(bytes))
}

fn read_pod_le<T: Copy>(buf: &[u8], pos: usize) -> Option<T> {
    let sz = size_of::<T>();
    let end = pos.checked_add(sz)?;
    let slice = buf.get(pos..end)?;
    // SAFETY: `T` is a plain-old-data `#[repr(C)]` Binder ABI struct and `slice`
    // has exact length `size_of::<T>()`; `read_unaligned` handles arbitrary alignment.
    Some(unsafe { core::ptr::read_unaligned(slice.as_ptr().cast::<T>()) })
}

fn read_precopied(
    data_addr: u64,
    data_bytes: &[u8],
    offsets_addr: u64,
    offsets_bytes: &[u8],
    addr: u64,
    dst: &mut [u8],
) -> Result<(), BinderError> {
    if dst.is_empty() {
        return Ok(());
    }
    if !data_bytes.is_empty() {
        let end = data_addr
            .checked_add(data_bytes.len() as u64)
            .ok_or(BinderError::BufferOutOfBounds)?;
        let req_end = addr
            .checked_add(dst.len() as u64)
            .ok_or(BinderError::BufferOutOfBounds)?;
        if addr >= data_addr && req_end <= end {
            let off = (addr - data_addr) as usize;
            dst.copy_from_slice(&data_bytes[off..off + dst.len()]);
            return Ok(());
        }
    }
    if !offsets_bytes.is_empty() {
        let end = offsets_addr
            .checked_add(offsets_bytes.len() as u64)
            .ok_or(BinderError::BufferOutOfBounds)?;
        let req_end = addr
            .checked_add(dst.len() as u64)
            .ok_or(BinderError::BufferOutOfBounds)?;
        if addr >= offsets_addr && req_end <= end {
            let off = (addr - offsets_addr) as usize;
            dst.copy_from_slice(&offsets_bytes[off..off + dst.len()]);
            return Ok(());
        }
    }
    Err(BinderError::BufferOutOfBounds)
}

fn take_duped_fd(duped_fds: &mut [(i32, i32, bool)], src_fd: i32) -> Result<i32, BinderError> {
    if let Some(slot) = duped_fds
        .iter_mut()
        .find(|(s, _, used)| *s == src_fd && !*used)
    {
        slot.2 = true;
        return Ok(slot.1);
    }
    Err(BinderError::InvalidHandle)
}

struct PreCopiedTxn {
    data_addr: u64,
    data_bytes: Vec<u8>,
    offsets_addr: u64,
    offsets_bytes: Vec<u8>,
    /// Pre-duplicated `(src_fd, dst_fd, consumed)` pairs allocated outside `BINDER_GLOBAL`.
    duped_fds: Vec<(i32, i32, bool)>,
}

impl PreCopiedTxn {
    fn empty() -> Self {
        Self {
            data_addr: 0,
            data_bytes: Vec::new(),
            offsets_addr: 0,
            offsets_bytes: Vec::new(),
            duped_fds: Vec::new(),
        }
    }
}

/// Copies sender payload + offsets into kernel buffers and pre-duplicates any
/// `BINDER_TYPE_FD` descriptors strictly **outside** `BINDER_GLOBAL`.
fn precopy_binder_txn<C: BinderHost>(
    cx: &mut C,
    txn: &BinderTransactionData,
) -> Result<PreCopiedTxn, Errno> {
    let mut pre = PreCopiedTxn::empty();
    let data_size = txn.data_size as usize;
    let offsets_size = txn.offsets_size as usize;
    if data_size > MAX_BINDER_ARENA_COPY || offsets_size > MAX_BINDER_OFFSETS_BYTES {
        return Err(Errno::EINVAL);
    }
    if offsets_size % 8 != 0 {
        return Err(Errno::EINVAL);
    }
    if data_size > 0 {
        if txn.data_buffer == 0 {
            return Err(Errno::EFAULT);
        }
        let mut dbuf = alloc::vec![0u8; data_size];
        cx.copy_from_user(txn.data_buffer as usize, &mut dbuf)?;
        pre.data_addr = txn.data_buffer;
        pre.data_bytes = dbuf;
    }
    if offsets_size > 0 {
        if txn.data_offsets == 0 {
            return Err(Errno::EFAULT);
        }
        let mut obuf = alloc::vec![0u8; offsets_size];
        cx.copy_from_user(txn.data_offsets as usize, &mut obuf)?;
        pre.offsets_addr = txn.data_offsets;
        pre.offsets_bytes = obuf;
    }
    let num_offsets = offsets_size / 8;
    for i in 0..num_offsets {
        let Some(obj_off) = read_pod_le::<u64>(&pre.offsets_bytes, i * 8) else {
            break;
        };
        let obj_off = obj_off as usize;
        if let Some(hdr) = read_pod_le::<BinderObjectHeader>(&pre.data_bytes, obj_off) {
            if hdr.obj_type == BINDER_TYPE_FD {
                if let Some(fd_obj) = read_pod_le::<BinderFdObject>(&pre.data_bytes, obj_off) {
                    let src_fd = fd_obj.fd as i32;
                    let file = match cx.fget(src_fd) {
                        Ok(f) => f,
                        Err(e) => {
                            drop_unused_duped_fds(cx, &mut [pre]);
                            return Err(e);
                        }
                    };
                    let dst_fd = match cx.fd_install(file, 0) {
                        Ok(fd) => fd,
                        Err(e) => {
                            drop_unused_duped_fds(cx, &mut [pre]);
                            return Err(e);
                        }
                    };
                    pre.duped_fds.push((src_fd, dst_fd, false));
                }
            }
        }
    }
    Ok(pre)
}

fn drop_unused_duped_fds<C: BinderHost>(cx: &mut C, pres: &mut [PreCopiedTxn]) {
    for pre in pres.iter_mut() {
        for &(_, dst_fd, consumed) in &pre.duped_fds {
            if !consumed {
                let _ = cx.close_fd(dst_fd);
            }
        }
        pre.duped_fds.clear();
    }
}

enum ParsedBinderCmd {
    Transaction {
        txn: BinderTransactionData,
        buffers_size: u64,
        pre_idx: usize,
    },
    Reply {
        txn: BinderTransactionData,
        buffers_size: u64,
        pre_idx: usize,
    },
    FreeBuffer(u64),
    IncRefs(u32),
    Acquire(u32),
    Release(u32),
    DecRefs(u32),
    EnterLooper,
    ExitLooper,
    DeadBinderDone(u64),
    RequestDeath(BinderHandleCookie),
    ClearDeath(BinderHandleCookie),
}

fn parse_and_precopy_write_buf<C: BinderHost>(
    cx: &mut C,
    write_buf: &[u8],
) -> Result<(Vec<ParsedBinderCmd>, Vec<PreCopiedTxn>, usize), Errno> {
    let mut cmds = Vec::new();
    let mut pres = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= write_buf.len() {
        let Some(cmd) = read_u32_le(write_buf, &mut pos) else {
            break;
        };
        match cmd {
            BC_TRANSACTION => {
                let sz = size_of::<BinderTransactionData>();
                let Some(txn) = read_pod_le::<BinderTransactionData>(write_buf, pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                let pre = match precopy_binder_txn(cx, &txn) {
                    Ok(p) => p,
                    Err(e) => {
                        drop_unused_duped_fds(cx, &mut pres);
                        return Err(e);
                    }
                };
                let pre_idx = pres.len();
                pres.push(pre);
                cmds.push(ParsedBinderCmd::Transaction {
                    txn,
                    buffers_size: 0,
                    pre_idx,
                });
            }
            BC_TRANSACTION_SG => {
                let sz = size_of::<BinderTransactionDataSg>();
                let Some(sg) = read_pod_le::<BinderTransactionDataSg>(write_buf, pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                let pre = match precopy_binder_txn(cx, &sg.transaction_data) {
                    Ok(p) => p,
                    Err(e) => {
                        drop_unused_duped_fds(cx, &mut pres);
                        return Err(e);
                    }
                };
                let pre_idx = pres.len();
                pres.push(pre);
                cmds.push(ParsedBinderCmd::Transaction {
                    txn: sg.transaction_data,
                    buffers_size: sg.buffers_size,
                    pre_idx,
                });
            }
            BC_REPLY => {
                let sz = size_of::<BinderTransactionData>();
                let Some(txn) = read_pod_le::<BinderTransactionData>(write_buf, pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                let pre = match precopy_binder_txn(cx, &txn) {
                    Ok(p) => p,
                    Err(e) => {
                        drop_unused_duped_fds(cx, &mut pres);
                        return Err(e);
                    }
                };
                let pre_idx = pres.len();
                pres.push(pre);
                cmds.push(ParsedBinderCmd::Reply {
                    txn,
                    buffers_size: 0,
                    pre_idx,
                });
            }
            BC_REPLY_SG => {
                let sz = size_of::<BinderTransactionDataSg>();
                let Some(sg) = read_pod_le::<BinderTransactionDataSg>(write_buf, pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                let pre = match precopy_binder_txn(cx, &sg.transaction_data) {
                    Ok(p) => p,
                    Err(e) => {
                        drop_unused_duped_fds(cx, &mut pres);
                        return Err(e);
                    }
                };
                let pre_idx = pres.len();
                pres.push(pre);
                cmds.push(ParsedBinderCmd::Reply {
                    txn: sg.transaction_data,
                    buffers_size: sg.buffers_size,
                    pre_idx,
                });
            }
            BC_FREE_BUFFER => {
                let Some(ptr) = read_u64_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::FreeBuffer(ptr));
            }
            BC_INCREFS => {
                let Some(h) = read_u32_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::IncRefs(h));
            }
            BC_ACQUIRE => {
                let Some(h) = read_u32_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::Acquire(h));
            }
            BC_RELEASE => {
                let Some(h) = read_u32_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::Release(h));
            }
            BC_DECREFS => {
                let Some(h) = read_u32_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::DecRefs(h));
            }
            BC_ENTER_LOOPER | BC_REGISTER_LOOPER => cmds.push(ParsedBinderCmd::EnterLooper),
            BC_EXIT_LOOPER => cmds.push(ParsedBinderCmd::ExitLooper),
            BC_DEAD_BINDER_DONE => {
                let Some(cookie) = read_u64_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::DeadBinderDone(cookie));
            }
            BC_REQUEST_DEATH_NOTIFICATION => {
                let sz = size_of::<BinderHandleCookie>();
                let Some(hc) = read_pod_le::<BinderHandleCookie>(write_buf, pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                cmds.push(ParsedBinderCmd::RequestDeath(hc));
            }
            BC_CLEAR_DEATH_NOTIFICATION => {
                let sz = size_of::<BinderHandleCookie>();
                let Some(hc) = read_pod_le::<BinderHandleCookie>(write_buf, pos) else {
                    drop_unused_duped_fds(cx, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                cmds.push(ParsedBinderCmd::ClearDeath(hc));
            }
            _ => {
                drop_unused_duped_fds(cx, &mut pres);
                return Err(Errno::EINVAL);
            }
        }
    }
    Ok((cmds, pres, pos))
}

/// Drop the transactions and replies that the policy refuses, before the
/// driver sees them. The sender is told with `BR_FAILED_REPLY`.
fn mac_binder_filter<C: BinderHost>(
    cx: &mut C,
    instance_id: u32,
    cmds: Vec<ParsedBinderCmd>,
    pres: &[PreCopiedTxn],
    wakes: &mut Vec<u64>,
) -> Result<Vec<ParsedBinderCmd>, Errno> {
    if !cx.mac_active() {
        return Ok(cmds);
    }
    let pid = cx.pid();
    let mut allowed = Vec::with_capacity(cmds.len());
    for cmd in cmds {
        let (target, pre_idx, reply) = match &cmd {
            ParsedBinderCmd::Transaction { txn, pre_idx, .. } => (
                with_binder_ctx(instance_id, |ctx| {
                    ctx.resolve_handle(pid, txn.target as u32)
                        .ok()
                        .map(|node| node.owner_pid)
                })?,
                *pre_idx,
                false,
            ),
            ParsedBinderCmd::Reply { pre_idx, .. } => (
                with_binder_ctx(instance_id, |ctx| {
                    ctx.proc_state(pid).and_then(|p| p.peek_reply_waiter())
                })?,
                *pre_idx,
                true,
            ),
            _ => {
                allowed.push(cmd);
                continue;
            }
        };
        // Without a target the driver reports its own error.
        let Some(target) = target else {
            allowed.push(cmd);
            continue;
        };
        let target = cx.target_task_sid(target);
        let pre = &pres[pre_idx];
        let transfer = pre.offsets_bytes.chunks_exact(8).any(|offset| {
            let offset = u64::from_le_bytes(offset.try_into().unwrap_or_default());
            read_pod_le::<BinderObjectHeader>(&pre.data_bytes, offset as usize)
                .is_some_and(|header| header.obj_type != BINDER_TYPE_FD)
        });
        let fds: Vec<i32> = pre.duped_fds.iter().map(|&(source, _, _)| source).collect();
        match cx.mac_binder_transaction(target, !reply, transfer, &fds) {
            Ok(()) => allowed.push(cmd),
            Err(_) => {
                let waiter = with_binder_ctx(instance_id, |ctx| {
                    ctx.fail_command(pid, reply).map_err(binder_to_errno)
                })??;
                wakes.extend(waiter);
            }
        }
    }
    Ok(allowed)
}

fn binder_write_read<C: BinderHost>(
    cx: &mut C,
    instance_id: u32,
    arg: usize,
) -> Result<usize, Errno> {
    if arg == 0 {
        return Err(Errno::EFAULT);
    }
    let pid = cx.pid();
    let euid = cx.euid();
    let tid = cx.tid();
    let mut bwr: BinderWriteRead = read_user_val(cx, arg)?;
    if bwr.write_size > MAX_BINDER_RW_BUF as u64 || bwr.read_size > MAX_BINDER_RW_BUF as u64 {
        return Err(Errno::EINVAL);
    }
    let write_buf = if bwr.write_size > 0 {
        if bwr.write_buffer == 0 {
            return Err(Errno::EFAULT);
        }
        let mut wb = alloc::vec![0u8; bwr.write_size as usize];
        cx.copy_from_user(bwr.write_buffer as usize, &mut wb)?;
        wb
    } else {
        Vec::new()
    };
    let mut read_buf = if bwr.read_size > 0 {
        if bwr.read_buffer == 0 {
            return Err(Errno::EFAULT);
        }
        alloc::vec![0u8; bwr.read_size as usize]
    } else {
        Vec::new()
    };

    // Pre-copy sender payloads & pre-dup FDs outside `BINDER_GLOBAL`.
    let (cmds, mut pres, wconsumed) = parse_and_precopy_write_buf(cx, &write_buf)?;
    let mut wakes: Vec<u64> = Vec::new();
    let mut should_block = false;

    let cmds = mac_binder_filter(cx, instance_id, cmds, &pres, &mut wakes)?;

    let exec_res = with_binder_ctx(instance_id, |ctx| {
        for c in cmds {
            match c {
                ParsedBinderCmd::Transaction {
                    txn,
                    buffers_size,
                    pre_idx,
                } => {
                    let pre = &mut pres[pre_idx];
                    let data_addr = pre.data_addr;
                    let data_bytes = pre.data_bytes.as_slice();
                    let offsets_addr = pre.offsets_addr;
                    let offsets_bytes = pre.offsets_bytes.as_slice();
                    let duped_fds = pre.duped_fds.as_mut_slice();
                    let (_, wake) = ctx
                        .send_transaction_with_arena(
                            pid,
                            euid,
                            txn,
                            buffers_size,
                            |addr, dst| {
                                read_precopied(
                                    data_addr,
                                    data_bytes,
                                    offsets_addr,
                                    offsets_bytes,
                                    addr,
                                    dst,
                                )
                            },
                            |pa, off, src| cx.copy_to_phys_page(pa, off, src),
                            |pa, off, dst| cx.copy_from_phys_page(pa, off, dst),
                            |_from, src_fd| take_duped_fd(duped_fds, src_fd),
                        )
                        .map_err(binder_to_errno)?;
                    if let Some(wtid) = wake {
                        wakes.push(wtid);
                    }
                }
                ParsedBinderCmd::Reply {
                    txn,
                    buffers_size,
                    pre_idx,
                } => {
                    let pre = &mut pres[pre_idx];
                    let data_addr = pre.data_addr;
                    let data_bytes = pre.data_bytes.as_slice();
                    let offsets_addr = pre.offsets_addr;
                    let offsets_bytes = pre.offsets_bytes.as_slice();
                    let duped_fds = pre.duped_fds.as_mut_slice();
                    let (_, wake) = ctx
                        .send_reply_with_arena(
                            pid,
                            euid,
                            txn,
                            buffers_size,
                            |addr, dst| {
                                read_precopied(
                                    data_addr,
                                    data_bytes,
                                    offsets_addr,
                                    offsets_bytes,
                                    addr,
                                    dst,
                                )
                            },
                            |pa, off, src| cx.copy_to_phys_page(pa, off, src),
                            |pa, off, dst| cx.copy_from_phys_page(pa, off, dst),
                            |_from, src_fd| take_duped_fd(duped_fds, src_fd),
                        )
                        .map_err(binder_to_errno)?;
                    if let Some(wtid) = wake {
                        wakes.push(wtid);
                    }
                }
                ParsedBinderCmd::FreeBuffer(ptr) => {
                    let has_tracked = ctx
                        .proc_state(pid)
                        .is_some_and(|p| p.find_allocation(ptr).is_some());
                    if has_tracked {
                        let _ = ctx
                            .free_proc_buffer_with_zero(pid, ptr, |pa, off, len| {
                                cx.zero_phys_range(pa, off, len)
                            })
                            .map_err(binder_to_errno)?;
                    } else if let Some(p) = ctx.proc_state_mut(pid) {
                        p.freed_buffers = p.freed_buffers.saturating_add(1);
                    }
                }
                ParsedBinderCmd::IncRefs(h) => {
                    ctx.inc_ref(pid, h, false).map_err(binder_to_errno)?;
                }
                ParsedBinderCmd::Acquire(h) => {
                    ctx.inc_ref(pid, h, true).map_err(binder_to_errno)?;
                }
                ParsedBinderCmd::Release(h) => {
                    ctx.dec_ref(pid, h, true).map_err(binder_to_errno)?;
                }
                ParsedBinderCmd::DecRefs(h) => {
                    ctx.dec_ref(pid, h, false).map_err(binder_to_errno)?;
                }
                ParsedBinderCmd::EnterLooper => {
                    if let Some(p) = ctx.proc_state_mut(pid) {
                        p.looper_threads = p.looper_threads.saturating_add(1);
                    }
                }
                ParsedBinderCmd::ExitLooper => {
                    if let Some(p) = ctx.proc_state_mut(pid) {
                        p.looper_threads = p.looper_threads.saturating_sub(1);
                    }
                }
                ParsedBinderCmd::DeadBinderDone(cookie) => {
                    if let Some(p) = ctx.proc_state_mut(pid) {
                        p.ack_death(cookie);
                    }
                }
                ParsedBinderCmd::RequestDeath(hc) => {
                    ctx.request_death_notification(pid, hc.handle, hc.cookie)
                        .map_err(binder_to_errno)?;
                }
                ParsedBinderCmd::ClearDeath(hc) => {
                    if let Some(wtid) = ctx
                        .clear_death_notification_with_wake(pid, hc.handle, hc.cookie)
                        .map_err(binder_to_errno)?
                    {
                        wakes.push(wtid);
                    }
                }
            }
        }
        let (_, rconsumed) = if !read_buf.is_empty() {
            ctx.process_write_read(pid, &[], &mut read_buf)
                .map_err(binder_to_errno)?
        } else {
            (0, 0)
        };
        if !read_buf.is_empty() && rconsumed == 0 && !ctx.has_pending_work(pid) {
            ctx.set_waiter(pid, Some(tid));
            should_block = true;
        }
        Ok(rconsumed)
    });

    // Drop any unused pre-duplicated FDs and wake target waiters OUTSIDE `BINDER_GLOBAL`.
    drop_unused_duped_fds(cx, &mut pres);
    for wtid in wakes {
        cx.wake_binder_waiters(instance_id, wtid);
    }

    let rconsumed = exec_res??;
    if !read_buf.is_empty() && rconsumed == 0 && should_block && cx.unwind_on_exit() {
        if cx.has_unmasked_pending() {
            let _ = with_binder_ctx(instance_id, |ctx| {
                ctx.set_waiter(pid, None);
            });
            return Err(Errno::EINTR);
        }
        cx.block_on_binder(instance_id);
    } else if should_block && !cx.unwind_on_exit() {
        let _ = with_binder_ctx(instance_id, |ctx| {
            ctx.set_waiter(pid, None);
        });
    }
    if rconsumed > 0 {
        cx.copy_to_user(bwr.read_buffer as usize, &read_buf[..rconsumed])?;
    }
    bwr.write_consumed = wconsumed as u64;
    bwr.read_consumed = rconsumed as u64;
    write_user_val(cx, arg, bwr)?;
    Ok(0)
}

/// An open Binder device descriptor.
struct BinderFile {
    instance_id: u32,
    owner_pid: i32,
}

impl<C: BinderHost> FileOperations<C> for BinderFile {
    fn llseek(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _offset: isize,
        _whence: i32,
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn unlocked_ioctl(
        &self,
        _file: &File<C>,
        cx: &mut C,
        cmd: u32,
        arg: usize,
    ) -> Result<usize, Errno> {
        let instance_id = self.instance_id;
        let pid = cx.pid();
        let tid = cx.tid();
        match cmd {
            BINDER_VERSION => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let ver: BinderVersion =
                    with_binder_ctx(instance_id, |ctx| ctx.protocol_version())?;
                write_user_val(cx, arg, ver)?;
                Ok(0)
            }
            BINDER_SET_MAX_THREADS => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let max: u32 = read_user_val(cx, arg)?;
                with_binder_ctx(instance_id, |ctx| {
                    ctx.set_max_threads(max).map_err(binder_to_errno)
                })??;
                Ok(0)
            }
            BINDER_SET_CONTEXT_MGR => {
                // Android passes literal integer 0 (not a pointer) for BINDER_SET_CONTEXT_MGR.
                cx.mac_binder_context_mgr()?;
                with_binder_ctx(instance_id, |ctx| {
                    ctx.set_context_mgr(pid, 0).map_err(binder_to_errno)
                })??;
                Ok(0)
            }
            BINDER_SET_CONTEXT_MGR_EXT => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let fbo: FlatBinderObject = read_user_val(cx, arg)?;
                cx.mac_binder_context_mgr()?;
                with_binder_ctx(instance_id, |ctx| {
                    ctx.set_context_mgr(pid, fbo.flags).map_err(binder_to_errno)
                })??;
                Ok(0)
            }
            BINDER_THREAD_EXIT => {
                with_binder_ctx(instance_id, |ctx| {
                    let _ = ctx.remove_thread(pid, tid);
                })?;
                Ok(0)
            }
            BINDER_FREEZE => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let info: BinderFreezeInfo = read_user_val(cx, arg)?;
                binder_freeze(instance_id, info)?;
                Ok(0)
            }
            BINDER_GET_FROZEN_INFO => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let info: BinderFrozenStatusInfo = read_user_val(cx, arg)?;
                let status = binder_get_frozen_info(instance_id, info.pid)?;
                write_user_val(cx, arg, status)?;
                Ok(0)
            }
            BINDER_CTL_ADD => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut dev: BinderfsDevice = read_user_val(cx, arg)?;
                let _id = binder_ctl_add_global(&mut dev, |name, major, minor| {
                    cx.publish_binder_device(name, major, minor);
                })?;
                write_user_val(cx, arg, dev)?;
                Ok(0)
            }
            BINDER_WRITE_READ => binder_write_read(cx, instance_id, arg),
            _ => Err(Errno::ENOTTY),
        }
    }

    fn mmap(
        &self,
        _file: &File<C>,
        cx: &mut C,
        request: &MmapRequest<C::PageFlags>,
        vma: &mut VmArea,
    ) -> Result<(), Errno> {
        let mprot = MmapProt(request.prot);
        if mprot.contains(MmapProt::WRITE) || mprot.contains(MmapProt::EXEC) {
            return Err(Errno::EPERM);
        }
        let num_pages = (request.len as usize) / PAGE_SIZE;
        if request.offset != 0 || num_pages > MAX_TRACKED_PAGES {
            return Err(Errno::EINVAL);
        }
        let binder_flags = cx.binder_page_flags();
        let mut new_pas: Vec<u64> = Vec::with_capacity(num_pages);
        for p in 0..num_pages {
            let Some(pa) = pmm_alloc_frame_reclaim() else {
                for allocated in new_pas {
                    let _ = pmm_free_frame(allocated);
                }
                return Err(Errno::ENOMEM);
            };
            cx.zero_phys_page(pa);
            let page_va = (request.va as usize) + p * PAGE_SIZE;
            if let Err(e) = cx.map_shared_page(page_va, pa as usize, &binder_flags) {
                let _ = pmm_free_frame(pa);
                for allocated in new_pas {
                    let _ = pmm_free_frame(allocated);
                }
                return Err(e);
            }
            new_pas.push(pa);
        }
        let pid = cx.pid();
        let mut old_pas: Vec<u64> = Vec::new();
        let attach_res = with_binder_ctx(self.instance_id, |ctx| {
            if let Some(proc_state) = ctx.proc_state_mut(pid) {
                let _ = proc_state.page_range.drain_all_pages(|pa| old_pas.push(pa));
            }
            ctx.set_mmap_arena(pid, request.va, request.len as usize)
                .map_err(binder_to_errno)?;
            if let Some(proc_state) = ctx.proc_state_mut(pid) {
                for (p, &pa) in new_pas.iter().enumerate() {
                    if let Some(prev) = proc_state.page_range.attach_page(p, pa) {
                        old_pas.push(prev);
                    }
                }
            }
            Ok(())
        });
        for pa in old_pas {
            let _ = pmm_free_frame(pa);
        }
        match attach_res {
            Ok(Ok(())) => {}
            Ok(Err(e)) | Err(e) => {
                for pa in new_pas {
                    let _ = pmm_free_frame(pa);
                }
                return Err(e);
            }
        }
        cx.finish_shared_map(false);

        vma.prot = vma.prot.union(VmProt::MAY_READ);
        vma.kind = VmKind::Binder;
        vma.binder_id = Some(self.instance_id);
        vma.prot_mask = MmapProt::READ;
        let label = b"/dev/binder";
        vma.name.fill(0);
        vma.name[..label.len()].copy_from_slice(label);
        vma.name_len = label.len();
        Ok(())
    }

    fn getattr(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        stat.st_ino = 5000 + u64::from(self.instance_id);
        stat.st_mode = 0o020_666; // S_IFCHR | 0666
        Ok(())
    }

    fn security(
        &self,
        _file: &File<C>,
        cx: &mut C,
    ) -> Result<Option<(u32, &'static str)>, Errno> {
        cx.path_security("/dev/binderfs/binder", false)
    }

    fn release(&self, _file: &File<C>, cx: &mut C, _put: &mut Vec<Arc<File<C>>>) {
        binder_dec_open_and_maybe_unregister(self.instance_id, self.owner_pid, |inst, tid| {
            cx.wake_binder_waiters(inst, tid);
        });
    }
}

/// Opens a Binder device instance and installs its descriptor.
pub fn open_binder<C: BinderHost>(
    cx: &mut C,
    instance_id: u32,
    fd_flags: i32,
    status_flags: i32,
) -> Result<usize, Errno> {
    let owner_pid = cx.pid();
    let euid = cx.euid();
    binder_open_instance(instance_id, owner_pid, euid)?;
    let file = Arc::new(File::new(
        Box::new(BinderFile {
            instance_id,
            owner_pid,
        }),
        None,
        status_flags,
    ));
    cx.fd_install(file, fd_flags).map(|fd| fd as usize)
}

/// Handles `BINDER_FREEZE` for the specified global Binder instance ID.
pub fn binder_freeze(instance_id: u32, info: BinderFreezeInfo) -> Result<(), Errno> {
    with_binder_ctx(instance_id, |ctx| {
        ctx.freeze_process(info).map_err(binder_to_errno)
    })?
}

/// Handles `BINDER_GET_FROZEN_INFO` for the specified global Binder instance ID.
pub fn binder_get_frozen_info(
    instance_id: u32,
    pid: u32,
) -> Result<BinderFrozenStatusInfo, Errno> {
    with_binder_ctx(instance_id, |ctx| {
        ctx.get_frozen_info(pid).map_err(binder_to_errno)
    })?
}
