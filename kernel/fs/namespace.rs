//! The default mount tree, `mount(2)` and `umount2(2)`.
//!
//! Mounts are private to a mount namespace and never propagate, so the
//! propagation flags are accepted without effect (also `MS_SHARED`, which
//! Android's init sets on `/mnt`).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;

use rusnux_linux_compat::errno::Errno;

use crate::cgroupfs::{CgroupFs, CGROUPS};
use crate::runtime::{KernelSyscallRuntime, ReadOnlyFsBackend};
use crate::vfs::{devtmpfs, sysfs, Filesystem, NodeKind, ProcFs, SysFs, TmpFs, Vfs, VfsError};

const MS_RDONLY: usize = 1;
const MS_REMOUNT: usize = 32;
const MS_BIND: usize = 4096;
const MS_MOVE: usize = 8192;
const MS_PROPAGATION: usize = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);
const MNT_DETACH: i32 = 2;

use rusnux_fs::namespace::SubtreeFs;
fn controllers(data: &str) -> Result<u8, Errno> {
    let mut mask = 0;
    for option in data.split(',').filter(|o| !o.is_empty()) {
        match rusnux_cgroup::controller_bit(option) {
            Some(bit) => mask |= bit,
            // Named hierarchies and unimplemented controllers.
            None => return Err(Errno::EINVAL),
        }
    }
    if mask == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(mask)
}

pub(super) fn sys_mount(
    rt: &mut KernelSyscallRuntime,
    source: usize,
    target: usize,
    fstype: usize,
    flags: usize,
    data: usize,
) -> Result<usize, Errno> {
    if rt.cred.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(crate::CAP_SYS_ADMIN)?;
    let target = rt.absolute(&rt.read_cstr(target, 256)?);
    let st = rt
        .vfs
        .as_ref()
        .ok_or(Errno::ENOENT)?
        .stat(&target)
        .map_err(vfs_to_errno)?;
    rt.mac_mount(&target)?;
    if flags & (MS_REMOUNT | MS_MOVE) != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & MS_PROPAGATION != 0 {
        return Ok(0);
    }
    if st.kind != NodeKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    let read_only = flags & MS_RDONLY != 0;

    let fs: Box<dyn Filesystem> = if flags & MS_BIND != 0 {
        let source = rt.absolute(&rt.read_cstr(source, 256)?);
        rt.mac_path(&source, true, &["search"])?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
        if vfs.stat(&source).map_err(vfs_to_errno)?.kind != NodeKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        let (inner, prefix) = vfs.backing(&source).map_err(vfs_to_errno)?;
        Box::new(SubtreeFs {
            inner,
            prefix,
            read_only,
        })
    } else {
        let kind = rt.read_cstr(fstype, 32)?;
        let options = if data == 0 {
            String::new()
        } else {
            rt.read_cstr(data, 256)?
        };
        let fs: Box<dyn Filesystem> = match kind.as_str() {
            "proc" => Box::new(crate::procns::new_proc_view(
                ProcFs::new(),
                rt.ns.pid_children,
            )),
            "tmpfs" => Box::new(TmpFs::new()),
            "bpf" => crate::bpf_syscall::BpfFs::boxed(),
            "cgroup2" => {
                let root = crate::nsproxy::NS_TABLES.lock().cgroup_root(rt.ns.cgroup);
                CGROUPS.lock().init();
                Box::new(CgroupFs { root, v2: true })
            }
            "cgroup" => {
                let mask = controllers(&options)?;
                let root = CGROUPS.lock().mount_v1(mask).map_err(|_| Errno::EBUSY)?;
                Box::new(CgroupFs { root, v2: false })
            }
            // Every handle shows the same system-wide tree.
            "sysfs" => Box::new(SysFs::new()),
            "devtmpfs" => devtmpfs::system_fs(),
            _ => return Err(Errno::ENODEV),
        };
        if read_only {
            Box::new(SubtreeFs {
                inner: Arc::from(fs),
                prefix: String::new(),
                read_only,
            })
        } else {
            fs
        }
    };
    let vfs = rt.vfs.as_mut().ok_or(Errno::ENOENT)?;
    if flags & MS_BIND != 0 {
        vfs.mount_bind(&target, fs);
    } else {
        vfs.mount_over(&target, fs).map_err(|e| match e {
            VfsError::AlreadyExists => Errno::EBUSY,
            e => vfs_to_errno(e),
        })?;
    }
    Ok(0)
}

pub(super) fn sys_umount2(
    rt: &mut KernelSyscallRuntime,
    target: usize,
    flags: i32,
) -> Result<usize, Errno> {
    if rt.cred.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(crate::CAP_SYS_ADMIN)?;
    let target = rt.absolute(&rt.read_cstr(target, 256)?);
    let inside = |path: &str| {
        path.strip_prefix(target.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    let busy = inside(&rt.fs.lock().cwd)
        || rt
            .files
            .lock()
            .fds
            .iter()
            .flatten()
            .any(|entry| entry.file.vfs_path().is_some_and(inside));
    if busy && flags & MNT_DETACH == 0 {
        return Err(Errno::EBUSY);
    }
    let vfs = rt.vfs.as_mut().ok_or(Errno::ENOENT)?;
    vfs.unmount(&target, flags & MNT_DETACH != 0)
        .map_err(vfs_to_errno)?;
    Ok(0)
}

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
    let proc_fs = crate::procns::new_proc_view(ProcFs::new(), crate::nsproxy::INIT_PID_NS);
    let _ = vfs.mount("/dev", devtmpfs::system_fs());
    let _ = vfs.mount("/proc", Box::new(proc_fs));
    let _ = vfs.mount("/sys", Box::new(SysFs::new()));
    // Mount points for userspace to put cgroupfs and bpffs on.
    let _ = sysfs::create_dir_all("fs/cgroup");
    let _ = sysfs::create_dir_all("fs/bpf");
    vfs
}

pub(super) use rusnux_fs::namespace::vfs_to_errno;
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
