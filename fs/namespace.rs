use super::{KernelSyscallRuntime, ReadOnlyFsBackend};
use crate::vfs::{DevFs, ProcFs, SysFs, Vfs, VfsError};
use alloc::boxed::Box;
use rusnux_linux_compat::errno::Errno;

/// Constructs a default generic [`Vfs`] pre-mounted with core Unix/Linux
/// `/dev` nodes (`devtmpfs`), `/proc`, and `/sys`.
///
/// Optional subsystems (such as Android IPC `/dev/binderfs/*` and `/dev/ashmem`)
/// and vendor device nodes are registered separately by the active driver or
/// boot profile (see [`init_vfs_mounts_with_android_ipc`]).
pub fn init_vfs_mounts() -> Vfs {
    let mut dev = DevFs::new();
    dev.register_core_nodes();
    mount_default_vfs(dev)
}

/// Constructs a [`Vfs`] pre-mounted with core generic `/dev` nodes plus
/// optional Android IPC nodes (`/dev/binderfs/{binder,hwbinder,vndbinder}` and
/// `/dev/ashmem`), `/proc`, and `/sys`.
pub fn init_vfs_mounts_with_android_ipc() -> Vfs {
    let mut dev = DevFs::new();
    dev.register_core_nodes();
    dev.register_android_ipc_nodes();
    mount_default_vfs(dev)
}

fn mount_default_vfs(dev: DevFs) -> Vfs {
    let mut vfs = Vfs::new();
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

/// Mounts are fixed at boot. The permission checks still run, so a denied
/// caller sees the policy's answer instead of `ENOSYS`.
pub(super) fn sys_mount(
    rt: &mut KernelSyscallRuntime,
    _source: usize,
    target: usize,
    _fstype: usize,
    _flags: usize,
    _data: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(super::CAP_SYS_ADMIN)?;
    let path = rt.resolve_at(super::AT_FDCWD, target)?;
    rt.mac_mount(&path)?;
    Err(Errno::ENOSYS)
}

pub(super) fn sys_umount2(
    rt: &mut KernelSyscallRuntime,
    _target: usize,
    _flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(super::CAP_SYS_ADMIN)?;
    Err(Errno::ENOSYS)
}
