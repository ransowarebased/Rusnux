use super::{KernelSyscallRuntime, ReadOnlyFsBackend};
use crate::vfs::{devtmpfs, sysfs, ProcFs, SysFs, Vfs, VfsError};
use alloc::boxed::Box;
use rusnux_linux_compat::errno::Errno;

/// Constructs a default generic [`Vfs`] pre-mounted with core Unix/Linux
/// `/dev` nodes (`devtmpfs`), `/proc`, and `/sys`.
///
/// Optional subsystems (such as Android IPC `/dev/binderfs/*` and `/dev/ashmem`)
/// and vendor device nodes are registered separately by the active driver or
/// boot profile (see [`init_vfs_mounts_with_android_ipc`]).
pub fn init_vfs_mounts() -> Vfs {
    crate::device::driver_init();
    mount_default_vfs()
}

/// Constructs a [`Vfs`] pre-mounted with core generic `/dev` nodes plus
/// optional Android IPC nodes (`/dev/binderfs/{binder,hwbinder,vndbinder}` and
/// `/dev/ashmem`), `/proc`, and `/sys`.
pub fn init_vfs_mounts_with_android_ipc() -> Vfs {
    crate::device::android_ipc_init();
    mount_default_vfs()
}

fn mount_default_vfs() -> Vfs {
    let mut vfs = Vfs::new();
    let proc_fs = crate::procns::ProcView::new(ProcFs::new(), crate::nsproxy::INIT_PID_NS);
    let _ = vfs.mount("/dev", devtmpfs::system_fs());
    let _ = vfs.mount("/proc", Box::new(proc_fs));
    let _ = vfs.mount("/sys", Box::new(SysFs::new()));
    // Mount points for userspace to put cgroupfs and bpffs on.
    let _ = sysfs::create_dir_all("fs/cgroup");
    let _ = sysfs::create_dir_all("fs/bpf");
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
        VfsError::NoDevice => Errno::ENXIO,
        VfsError::Busy => Errno::EBUSY,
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
        *crate::ext4_file::RO_FS.lock() = Some(backend);
    }

    /// Detaches and returns the currently attached read-only filesystem backend, if any.
    pub fn take_ro_fs(&mut self) -> Option<Box<dyn ReadOnlyFsBackend + Send>> {
        crate::ext4_file::RO_FS.lock().take()
    }
}
