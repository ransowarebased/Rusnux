//! The default mount tree, bind mounts, `mount(2)` and `umount2(2)`.
//!
//! Mounts are private to a mount namespace and never propagate, so the
//! propagation flags are accepted without effect (also `MS_SHARED`, which
//! Android's init sets on `/mnt`).

shared_operations! {
    use crate::vfs::{DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};
    use alloc::{string::String, sync::Arc, vec::Vec};
    use rusnux_uapi::errno::Errno;

    /// A directory of another filesystem, optionally read only. Implements both
    /// bind mounts and `MS_RDONLY`.
    pub struct SubtreeFs {
        pub inner: Arc<dyn Filesystem>,
        pub prefix: String,
        pub read_only: bool,
    }

    impl SubtreeFs {
        fn path(&self, rel: &str) -> String {
            let rel = rel.trim_matches('/');
            match (self.prefix.is_empty(), rel.is_empty()) {
                (true, _) => String::from(rel),
                (_, true) => self.prefix.clone(),
                _ => alloc::format!("{}/{rel}", self.prefix),
            }
        }

        fn writable(&self) -> Result<(), VfsError> {
            if self.read_only {
                Err(VfsError::ReadOnly)
            } else {
                Ok(())
            }
        }
    }

    impl Filesystem for SubtreeFs {
        fn fs_type(&self) -> &'static str {
            self.inner.fs_type()
        }
        fn lookup(&self, rel: &str) -> Result<Stat, VfsError> {
            self.inner.lookup(&self.path(rel))
        }
        fn llookup(&self, rel: &str) -> Result<Stat, VfsError> {
            self.inner.llookup(&self.path(rel))
        }
        fn security_label(&self, ino: u64) -> Result<Option<Vec<u8>>, VfsError> {
            self.inner.security_label(ino)
        }
        fn set_security_label(&self, ino: u64, label: Vec<u8>) -> Result<(), VfsError> {
            self.writable()?;
            self.inner.set_security_label(ino, label)
        }
        fn read(&self, rel: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
            self.inner.read(&self.path(rel), offset, buf)
        }
        fn write(&self, rel: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
            self.writable()?;
            self.inner.write(&self.path(rel), offset, buf)
        }
        fn ioctl(&self, rel: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
            self.inner.ioctl(&self.path(rel), cmd, arg)
        }
        fn readdir(&self, rel: &str) -> Result<Vec<DirEntry>, VfsError> {
            self.inner.readdir(&self.path(rel))
        }
        fn create(&self, rel: &str, mode: u32, exclusive: bool) -> Result<Stat, VfsError> {
            self.writable()?;
            self.inner.create(&self.path(rel), mode, exclusive)
        }
        fn mkdir(&self, rel: &str, mode: u32) -> Result<Stat, VfsError> {
            self.writable()?;
            self.inner.mkdir(&self.path(rel), mode)
        }
        fn unlink(&self, rel: &str) -> Result<(), VfsError> {
            self.writable()?;
            self.inner.unlink(&self.path(rel))
        }
        fn rmdir(&self, rel: &str) -> Result<(), VfsError> {
            self.writable()?;
            self.inner.rmdir(&self.path(rel))
        }
        fn rename(&self, old: &str, new: &str) -> Result<(), VfsError> {
            self.writable()?;
            self.inner.rename(&self.path(old), &self.path(new))
        }
        fn symlink(&self, target: &str, link: &str) -> Result<Stat, VfsError> {
            self.writable()?;
            self.inner.symlink(target, &self.path(link))
        }
        fn link(&self, old: &str, new: &str) -> Result<Stat, VfsError> {
            self.writable()?;
            self.inner.link(&self.path(old), &self.path(new))
        }
        fn readlink(&self, rel: &str) -> Result<String, VfsError> {
            self.inner.readlink(&self.path(rel))
        }
        fn truncate(&self, rel: &str, size: u64) -> Result<(), VfsError> {
            self.writable()?;
            self.inner.truncate(&self.path(rel), size)
        }
        fn chmod(&self, rel: &str, mode: u32) -> Result<(), VfsError> {
            self.writable()?;
            self.inner.chmod(&self.path(rel), mode)
        }
        fn chown(&self, rel: &str, uid: Option<u32>, gid: Option<u32>) -> Result<(), VfsError> {
            self.writable()?;
            self.inner.chown(&self.path(rel), uid, gid)
        }
        fn utimes(
            &self,
            rel: &str,
            atime: Option<(u64, u64)>,
            mtime: Option<(u64, u64)>,
        ) -> Result<(), VfsError> {
            self.writable()?;
            self.inner.utimes(&self.path(rel), atime, mtime)
        }
        fn mknod(&self, rel: &str, kind: NodeKind, mode: u32, rdev: u64) -> Result<Stat, VfsError> {
            self.writable()?;
            self.inner.mknod(&self.path(rel), kind, mode, rdev)
        }
        fn statfs(&self) -> Result<VfsStatFs, VfsError> {
            self.inner.statfs()
        }
        fn is_read_only(&self) -> bool {
            self.read_only || self.inner.is_read_only()
        }
    }

    pub fn vfs_to_errno(err: VfsError) -> Errno {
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
}

task_operations! {
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::sync::Arc;

    pub(super) use rusnux_fs::namespace::vfs_to_errno;
    use rusnux_fs::namespace::SubtreeFs;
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
}
