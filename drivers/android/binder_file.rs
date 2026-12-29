use super::KernelSyscallRuntime;
use alloc::boxed::Box;
use rusnux_ipc::binder::{BinderContext, BinderDomain, BinderError};
use rusnux_linux_compat::errno::Errno;

pub(super) fn binder_to_errno(err: BinderError) -> Errno {
    match err {
        BinderError::AlreadyHasContextMgr => Errno::EBUSY,
        BinderError::NoContextMgr => Errno::ENOENT,
        BinderError::ProcessNotFound => Errno::ESRCH,
        BinderError::ProcessAlreadyExists => Errno::EEXIST,
        BinderError::TableFull | BinderError::QueueFull => Errno::ENOMEM,
        BinderError::QueueEmpty => Errno::EAGAIN,
        BinderError::DeadObject => Errno::EPIPE,
        BinderError::InvalidHandle
        | BinderError::InvalidCommand
        | BinderError::BufferTooSmall
        | BinderError::NodeNotFound
        | BinderError::MaxThreadsInvalid
        | BinderError::NoPendingReply => Errno::EINVAL,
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
}
