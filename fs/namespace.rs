use super::{KernelSyscallRuntime, ReadOnlyFsBackend};
use crate::vfs::{DevFs, ProcFs, SysFs, Vfs, VfsError};
use alloc::boxed::Box;
use rusnux_linux_compat::errno::Errno;

/// Constructs a default [`Vfs`] pre-mounted with `/dev` (including Android/MIUI
/// nodes such as `/dev/binder`, `/dev/ashmem`, `/dev/ion`, `/dev/kgsl-3d0`,
/// `/dev/qseecom`), `/proc`, and `/sys`.
pub fn init_vfs_mounts() -> Vfs {
    let mut vfs = Vfs::new();
    let mut dev = DevFs::new();
    dev.register_default_miui_nodes();
    let proc_fs = ProcFs::new();
    let mut sys = SysFs::new();
    sys.set_attr("kernel/name", "rusnux\n");
    sys.set_attr("kernel/version", "0.1.0\n");
    let _ = vfs.mount("/dev", Box::new(dev));
    let _ = vfs.mount("/proc", Box::new(proc_fs));
    let _ = vfs.mount("/sys", Box::new(sys));
    vfs
}

pub(super) fn vfs_to_errno(err: VfsError) -> Errno {
    match err {
        VfsError::NotFound => Errno::ENOENT,
        VfsError::AlreadyExists => Errno::EEXIST,
        VfsError::NotADirectory => Errno::ENOTDIR,
        VfsError::IsADirectory => Errno::EISDIR,
        VfsError::PermissionDenied => Errno::EACCES,
        VfsError::InvalidArg => Errno::EINVAL,
        VfsError::NotSupported => Errno::ENOSYS,
        VfsError::ReadOnly => Errno::EROFS,
        VfsError::IoError => Errno::EIO,
        VfsError::NoSpace => Errno::ENOSPC,
        VfsError::NotEmpty => Errno::ENOTEMPTY,
        VfsError::CrossDevice => Errno::EXDEV,
        VfsError::Loop => Errno::ELOOP,
    }
}

impl KernelSyscallRuntime {
    /// Attaches a mounted [`Vfs`] (see [`init_vfs_mounts`]).
    pub fn attach_vfs(&mut self, vfs: Vfs) {
        self.vfs = Some(vfs);
    }

    /// Attaches a pluggable read-only filesystem backend used for `O_RDONLY` paths
    /// not served by `/dev`, `/proc`, `/sys`, or `/sys/fs/selinux`.
    pub fn attach_ro_fs(&mut self, backend: Box<dyn ReadOnlyFsBackend + Send>) {
        self.ro_fs = Some(backend);
    }

    /// Detaches and returns the currently attached read-only filesystem backend, if any.
    pub fn take_ro_fs(&mut self) -> Option<Box<dyn ReadOnlyFsBackend + Send>> {
        self.ro_fs.take()
    }
}
