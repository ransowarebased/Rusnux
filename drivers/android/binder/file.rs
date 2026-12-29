use super::KernelSyscallRuntime;
use crate::mm::pmm::pmm_free_frame;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_arch_aarch64::IrqSafeSpinLock;
use rusnux_ipc::binder::{
    BinderContext, BinderDomain, BinderError, BinderFreezeInfo, BinderFrozenStatusInfo,
    BinderfsDevice, BinderfsTable, MAX_BINDERFS_INSTANCES,
};
use rusnux_linux_compat::errno::Errno;

/// Total number of global Binder instances (`0=binder`, `1=hwbinder`, `2=vndbinder`, `3..16` dynamic).
pub(crate) const MAX_BINDER_INSTANCES: usize = MAX_BINDERFS_INSTANCES;
const MAX_WAKE_BATCH: usize = 32;

/// Snapshot of a dynamically registered `binderfs` instance entry for `DevFs`.
#[derive(Clone, Debug)]
pub(crate) struct BinderInstanceInfo {
    pub(crate) id: u32,
    pub(crate) name: String,
    pub(crate) major: u8,
    pub(crate) minor: u8,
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

pub(super) fn binder_to_errno(err: BinderError) -> Errno {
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
pub(crate) fn binder_lookup_instance(path: &str) -> Option<u32> {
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

/// Lists all dynamically created `binderfs` instances (`3..MAX_BINDER_INSTANCES`).
pub(crate) fn binder_instance_list() -> Vec<BinderInstanceInfo> {
    let g = BINDER_GLOBAL.lock();
    let mut out = Vec::new();
    for idx in 3..MAX_BINDER_INSTANCES {
        let tid = g.table_ids[idx];
        if tid != 0 && g.contexts[idx].is_some() {
            if let Some((name, major, minor)) = g.table.lookup_by_id(tid) {
                out.push(BinderInstanceInfo {
                    id: idx as u32,
                    name: String::from(name),
                    major,
                    minor,
                });
            }
        }
    }
    out
}

/// Executes `f` against the global [`BinderContext`] for `instance_id`.
///
/// Callers must NEVER invoke FD-table mutations, scheduler wakes, `pmm_free_frame`,
/// or `uaccess` inside `f`.
pub(crate) fn with_binder_ctx<R, F: FnOnce(&mut BinderContext) -> R>(
    instance_id: u32,
    f: F,
) -> Result<R, Errno> {
    let mut g = BINDER_GLOBAL.lock();
    let ctx = g.ctx_mut(instance_id)?;
    Ok(f(ctx))
}

/// Registers `(pid, euid)` (if not already present) and increments `pid`'s open count.
pub(crate) fn binder_open_instance(instance_id: u32, pid: i32, euid: u32) -> Result<(), Errno> {
    with_binder_ctx(instance_id, |ctx| {
        match ctx.register_process_with_euid(pid, euid) {
            Ok(()) | Err(BinderError::ProcessAlreadyExists) => {}
            Err(e) => return Err(binder_to_errno(e)),
        }
        ctx.inc_open(pid).map(|_| ()).map_err(binder_to_errno)
    })?
}

/// Increments `pid`'s open count on `instance_id` (used by `dup`/`dup3`/`SCM_RIGHTS`).
pub(crate) fn binder_inc_open(instance_id: u32, pid: i32) {
    let _ = with_binder_ctx(instance_id, |ctx| {
        let _ = ctx.inc_open(pid);
    });
}

/// Decrements `pid`'s open count on `instance_id`; if it drops to `0`, unregisters `pid`,
/// frees all backing PMM frames, and wakes all `BR_DEAD_BINDER` subscribers **outside** the lock.
pub(crate) fn binder_dec_open_and_maybe_unregister(instance_id: u32, pid: i32) {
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
        let _ = crate::task::wake_binder_waiters(instance_id, tid);
    }
}

/// Drains and frees all PMM arena pages attached to `pid` on `instance_id` outside the lock.
pub(crate) fn binder_free_arena_pages(instance_id: u32, pid: i32) {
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
pub fn binder_unregister_pid_all(pid: i32) {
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
        let _ = crate::task::wake_binder_waiters(instance_id, tid);
    }
}

/// Handles `BINDER_CTL_ADD` against the global `binderfs` table and allocates a fresh
/// [`BinderContext`] slot (`3..MAX_BINDER_INSTANCES`).
pub(crate) fn binder_ctl_add_global(dev: &mut BinderfsDevice) -> Result<u32, Errno> {
    let end = dev
        .name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(dev.name.len());
    let name = core::str::from_utf8(&dev.name[..end]).map_err(|_| Errno::EINVAL)?;
    if matches!(name, "binder" | "hwbinder" | "vndbinder") {
        return Err(Errno::EEXIST);
    }
    let mut g = BINDER_GLOBAL.lock();
    let slot_idx = (3..MAX_BINDER_INSTANCES)
        .find(|&i| g.contexts[i].is_none())
        .ok_or(Errno::ENOMEM)?;
    let table_id = g.table.ctl_add_device(dev).map_err(binder_to_errno)?;
    g.table_ids[slot_idx] = table_id;
    g.contexts[slot_idx] = Some(Box::new(BinderContext::new(BinderDomain::Binder)));
    Ok(slot_idx as u32)
}

impl KernelSyscallRuntime {
    /// Handles `BINDER_FREEZE` for the specified global Binder instance ID.
    pub(super) fn binder_freeze(
        &mut self,
        instance_id: u32,
        info: BinderFreezeInfo,
    ) -> Result<(), Errno> {
        with_binder_ctx(instance_id, |ctx| {
            ctx.freeze_process(info).map_err(binder_to_errno)
        })?
    }

    /// Handles `BINDER_GET_FROZEN_INFO` for the specified global Binder instance ID.
    pub(super) fn binder_get_frozen_info(
        &mut self,
        instance_id: u32,
        pid: u32,
    ) -> Result<BinderFrozenStatusInfo, Errno> {
        with_binder_ctx(instance_id, |ctx| {
            ctx.get_frozen_info(pid).map_err(binder_to_errno)
        })?
    }
}
