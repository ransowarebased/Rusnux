use super::file::FdKind;
use super::{KernelSyscallRuntime, ReadOnlyFsBackend, AT_FDCWD};
use crate::vfs::{devtmpfs, Filesystem, NodeKind, ProcFs, SysFs, TmpFs, Vfs, VfsError};
use alloc::boxed::Box;
use rusnux_linux_compat::errno::Errno;

// `mount(2)` / `umount2(2)` flags.
const MS_REMOUNT: usize = 32;
const MS_BIND: usize = 4096;
const MS_MOVE: usize = 8192;
/// `MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED`.
const MS_PROPAGATION: usize = 0xf << 17;
const MNT_DETACH: i32 = 2;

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
    let _ = vfs.mount("/dev", devtmpfs::system_fs());
    let _ = vfs.mount("/proc", Box::new(ProcFs::new()));
    let _ = vfs.mount("/sys", Box::new(SysFs::new()));
    vfs
}

/// A new instance of a pseudo filesystem userspace may mount by name.
fn filesystem_by_name(name: &str) -> Option<Box<dyn Filesystem>> {
    Some(match name {
        "devtmpfs" => devtmpfs::system_fs(),
        "sysfs" => Box::new(SysFs::new()),
        "proc" => Box::new(ProcFs::new()),
        "tmpfs" => Box::new(TmpFs::new()),
        _ => return None,
    })
}

pub(super) fn sys_mount(
    rt: &mut KernelSyscallRuntime,
    _source: usize,
    target: usize,
    fstype: usize,
    flags: usize,
    _data: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(super::CAP_SYS_ADMIN)?;
    // Bind, move and remount are not implemented.
    if (flags & (MS_REMOUNT | MS_BIND | MS_MOVE)) != 0 {
        return Err(Errno::EINVAL);
    }
    let target = rt.resolve_at(AT_FDCWD, target)?;
    let st = rt
        .vfs
        .as_ref()
        .ok_or(Errno::ENOENT)?
        .stat(&target)
        .map_err(vfs_to_errno)?;
    if st.kind != NodeKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    // There is one mount namespace, so propagation changes have nothing to do.
    if (flags & MS_PROPAGATION) != 0 {
        return Ok(0);
    }
    let fstype = rt.read_cstr(fstype, 32)?;
    rt.mac_mount(&target)?;
    let fs = filesystem_by_name(&fstype).ok_or(Errno::ENODEV)?;
    rt.vfs
        .as_mut()
        .ok_or(Errno::ENOENT)?
        .mount_over(&target, fs)
        .map_err(|_| Errno::EBUSY)?;
    Ok(0)
}

pub(super) fn sys_umount2(
    rt: &mut KernelSyscallRuntime,
    target: usize,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(super::CAP_SYS_ADMIN)?;
    let target = rt.resolve_at(AT_FDCWD, target)?;
    let inside = |path: &str| {
        path.strip_prefix(target.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let busy = inside(&rt.cwd)
        || rt.fds.iter().flatten().any(
            |entry| matches!(&entry.kind, FdKind::VfsFile { path, .. } if inside(path)),
        );
    if busy && (flags & MNT_DETACH) == 0 {
        return Err(Errno::EBUSY);
    }
    match rt.vfs.as_mut().ok_or(Errno::ENOENT)?.umount(&target) {
        Ok(()) => Ok(0),
        Err(VfsError::NotEmpty) => Err(Errno::EBUSY),
        Err(e) => Err(vfs_to_errno(e)),
    }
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
