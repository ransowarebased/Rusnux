use super::KernelSyscallRuntime;
use alloc::boxed::Box;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};
use rusnux_ipc::binder::{
    BinderContext, BinderDomain, BinderError, BinderFreezeInfo, BinderFrozenStatusInfo,
    BinderfsDevice, BinderfsTable,
};
use rusnux_linux_compat::errno::Errno;

struct BinderfsGlobal {
    lock: AtomicBool,
    table: UnsafeCell<BinderfsTable>,
}

// SAFETY: Access to `table` is serialized by `lock` (`compare_exchange` with `Acquire` ordering
// on entry and `Release` store in `BinderfsGuard::drop`).
unsafe impl Sync for BinderfsGlobal {}

static BINDERFS_GLOBAL: BinderfsGlobal = BinderfsGlobal {
    lock: AtomicBool::new(false),
    table: UnsafeCell::new(BinderfsTable::new()),
};

struct BinderfsGuard;

impl Drop for BinderfsGuard {
    fn drop(&mut self) {
        BINDERFS_GLOBAL.lock.store(false, Ordering::Release);
    }
}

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

impl KernelSyscallRuntime {
    pub(super) fn binder_index(domain: BinderDomain) -> usize {
        match domain {
            BinderDomain::Binder => 0,
            BinderDomain::HwBinder => 1,
            BinderDomain::VndBinder => 2,
        }
    }

    /// Resolves a Binder IPC domain path.
    ///
    /// `/dev/binderfs/*` is the primary kernel-exposed interface; legacy
    /// `/dev/{binder,hwbinder,vndbinder}` paths remain accepted for userspace
    /// symlinks and early smoke-test compatibility.
    pub(super) fn parse_binder_domain(path: &str) -> Option<BinderDomain> {
        match path {
            "/dev/binder" | "/dev/binderfs/binder" => Some(BinderDomain::Binder),
            "/dev/hwbinder" | "/dev/binderfs/hwbinder" => Some(BinderDomain::HwBinder),
            "/dev/vndbinder" | "/dev/binderfs/vndbinder" => Some(BinderDomain::VndBinder),
            _ => None,
        }
    }

    pub(super) fn ensure_binder_ctx(&mut self, domain: BinderDomain) -> &mut BinderContext {
        let idx = Self::binder_index(domain);
        self.binders[idx].get_or_insert_with(|| Box::new(BinderContext::new(domain)))
    }

    /// Handles `BINDER_FREEZE` for the specified domain context.
    pub(super) fn binder_freeze(
        &mut self,
        domain: BinderDomain,
        info: BinderFreezeInfo,
    ) -> Result<(), Errno> {
        self.ensure_binder_ctx(domain)
            .freeze_process(info)
            .map_err(binder_to_errno)
    }

    /// Handles `BINDER_GET_FROZEN_INFO` for the specified domain context.
    pub(super) fn binder_get_frozen_info(
        &mut self,
        domain: BinderDomain,
        pid: u32,
    ) -> Result<BinderFrozenStatusInfo, Errno> {
        self.ensure_binder_ctx(domain)
            .get_frozen_info(pid)
            .map_err(binder_to_errno)
    }

    /// Handles `BINDER_CTL_ADD` against a caller-managed [`BinderfsTable`].
    pub(super) fn binder_ctl_add(
        table: &mut BinderfsTable,
        dev: &mut BinderfsDevice,
    ) -> Result<u32, Errno> {
        table.ctl_add_device(dev).map_err(binder_to_errno)
    }

    /// Handles `BINDER_CTL_ADD` against the global `binderfs` instance table.
    pub(super) fn binder_ctl_add_global(dev: &mut BinderfsDevice) -> Result<u32, Errno> {
        while BINDERFS_GLOBAL
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let _guard = BinderfsGuard;
        // SAFETY: `BINDERFS_GLOBAL.lock` was acquired above with `Acquire` ordering and is held
        // for the lifetime of `_guard`, guaranteeing exclusive access to `table`.
        let table = unsafe { &mut *BINDERFS_GLOBAL.table.get() };
        Self::binder_ctl_add(table, dev)
    }
}
