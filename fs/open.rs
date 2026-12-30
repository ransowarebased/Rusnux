shared_operations! {
    use rusnux_uapi::fcntl::*;

    // Open / descriptor flags (Linux AArch64 ABI).
    const O_ACCMODE: i32 = 0o3;
    const O_WRONLY: i32 = 0o1;
    pub const O_CREAT: i32 = 0o100;
    pub const O_EXCL: i32 = 0o200;
    pub const O_TRUNC: i32 = 0o1_000;
    // AArch64 values; other architectures put `O_DIRECT` and `O_LARGEFILE` here.
    pub const O_DIRECTORY: i32 = 0o40_000;
    pub const O_NOFOLLOW: i32 = 0o100_000;
    pub const O_PATH: i32 = 0o10_000_000;

    pub struct OpenFlags {
        pub fd_flags: i32,
        pub status_flags: i32,
        pub read: bool,
        pub write: bool,
        pub append: bool,
    }
    impl OpenFlags {
        pub fn parse(flags: i32) -> Self {
            let fd_flags = if (flags & O_CLOEXEC) != 0 {
                FD_CLOEXEC
            } else {
                0
            };
            let status_flags = flags & (O_NONBLOCK | O_APPEND);
            let accmode = flags & O_ACCMODE;
            let read = accmode != O_WRONLY;
            let write = accmode != O_RDONLY || (flags & O_TRUNC) != 0;
            let append = (flags & O_APPEND) != 0;

            Self {
                fd_flags,
                status_flags,
                read,
                write,
                append,
            }
        }
    }
}

task_operations! {
    use super::file_table::alloc_file;
    use super::namespace::vfs_to_errno;
    use super::proc_attr::{open_proc_attr, proc_attr_path};
    use super::selinuxfs::selinuxfs_rel;
    use super::tty_io::ConsoleFile;
    use super::vfs_file::VfsFile;
    use super::{KernelSyscallRuntime, AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW};
    use crate::ext4_file::Ext4File;
    use crate::fs::Path;
    use crate::vfs::char_dev::device_ops;
    use crate::vfs::{NodeKind, VfsError, ASHMEM_CHAR_RDEV};
    use alloc::string::String;
    use rusnux_fs::open::*;
    use rusnux_linux_compat::dispatch::SyscallHandler;
    use rusnux_linux_compat::errno::Errno;

    pub(super) fn sys_chdir(rt: &mut KernelSyscallRuntime, ptr: usize) -> Result<usize, Errno> {
        let path = rt.absolute(&rt.read_cstr(ptr, 256)?);
        let st = rt
            .vfs
            .as_ref()
            .ok_or(Errno::ENOENT)?
            .stat(&path)
            .map_err(vfs_to_errno)?;
        if st.kind != NodeKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        rt.mac_path(&path, true, &["search"])?;
        rt.fs.lock().cwd = path;
        Ok(0)
    }

    pub(super) fn sys_openat(
        rt: &mut KernelSyscallRuntime,
        dirfd: i32,
        pathname: usize,
        flags: i32,
        mode: u32,
    ) -> Result<usize, Errno> {
        let path = rt.resolve_at(dirfd, pathname)?;
        if path.starts_with("/proc/") && (path.ends_with("/maps") || path.ends_with("/smaps")) {
            crate::vfs::procfs::update_maps(rt.pid, rt.mm.lock().vmm.format_proc_maps());
        }
        if path.starts_with("/proc/") && path.ends_with("/mounts") {
            if let Some(vfs) = &rt.vfs {
                crate::vfs::procfs::update_mounts(vfs.format_mounts());
            }
        }
        let OpenFlags {
            fd_flags,
            status_flags,
            read,
            write,
            append,
        } = OpenFlags::parse(flags);
        if let Some(file) = crate::nsproxy::open_ns_file(rt, &path) {
            return rt.fd_install(file?, fd_flags).map(|fd| fd as usize);
        }

        if let Some((driver, instance_id)) = crate::char_dev::lookup(&path) {
            rt.mac_open(&path, true, read, write, append)?;
            return (driver.open)(rt, instance_id, fd_flags, status_flags);
        }

        if let Some((dir, attr)) = proc_attr_path(&path) {
            return open_proc_attr(rt, &path, dir, attr, read, write, fd_flags, status_flags);
        }

        if let Some(node) = selinuxfs_rel(&path) {
            return rt.open_selinuxfs(node, read, write, fd_flags, status_flags);
        }

        let nofollow = (flags & O_NOFOLLOW) != 0;
        let stat_res = rt.vfs.as_ref().map(|vfs| {
            if nofollow {
                vfs.lstat(&path)
            } else {
                vfs.stat(&path)
            }
        });
        let vfs_err = if let Some(stat_res) = stat_res {
            match stat_res {
                Ok(st) => {
                    if nofollow && st.kind == NodeKind::Symlink {
                        return Err(Errno::ELOOP);
                    }
                    if (flags & O_CREAT) != 0 && (flags & O_EXCL) != 0 {
                        return Err(Errno::EEXIST);
                    }
                    if (flags & O_DIRECTORY) != 0 && st.kind != NodeKind::Directory {
                        return Err(Errno::ENOTDIR);
                    }
                    rt.mac_open(&path, !nofollow, read, write, append)?;
                    // Device nodes are served by the driver their number names.
                    if (flags & O_PATH) == 0 {
                        if st.kind == NodeKind::CharDevice && st.rdev == ASHMEM_CHAR_RDEV {
                            return crate::ashmem_file::open_ashmem(rt, fd_flags, status_flags);
                        }
                        if device_ops(&st).is_err() {
                            return Err(Errno::ENXIO);
                        }
                    }
                    if (flags & O_TRUNC) != 0 && st.kind == NodeKind::Regular {
                        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
                        vfs.truncate(&path, 0).map_err(vfs_to_errno)?;
                    }
                    return install_vfs_file(rt, path, fd_flags, status_flags);
                }
                Err(VfsError::NotFound) if (flags & O_CREAT) != 0 => {
                    let create_mode = (mode & 0o7777) & !rt.fs.lock().umask;
                    let excl = (flags & O_EXCL) != 0;
                    let perms: &[&str] = match (read, write) {
                        (true, true) => &["open", "read", "write"],
                        (false, true) => &["open", "write"],
                        _ => &["open", "read"],
                    };
                    let label = rt.mac_create(&path, NodeKind::Regular, perms)?;
                    let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
                    vfs.create(&path, create_mode, excl).map_err(vfs_to_errno)?;
                    rt.label_created(&path, label)?;
                    return install_vfs_file(rt, path, fd_flags, status_flags);
                }
                Err(e) => Some(vfs_to_errno(e)),
            }
        } else {
            None
        };

        if let Some(found) = crate::ext4_file::RO_FS
            .lock()
            .as_mut()
            .map(|fs| fs.stat_size(&path).is_some())
        {
            let is_write = write || (flags & O_CREAT) != 0;
            if found {
                if is_write {
                    return Err(Errno::EROFS);
                }
                rt.mac_open(&path, true, true, false, false)?;
                let f_path = Path {
                    name: path,
                    ext4: true,
                };
                let file = alloc_file(Ext4File, Some(f_path), status_flags);
                return rt.fd_install(file, fd_flags).map(|fd| fd as usize);
            }
            if (flags & O_CREAT) != 0 {
                return Err(Errno::EROFS);
            }
        }

        Err(vfs_err.unwrap_or(Errno::ENOENT))
    }

    /// Install a file opened by path on the VFS; the console nodes get the
    /// terminal's operations.
    fn install_vfs_file(
        rt: &mut KernelSyscallRuntime,
        path: String,
        fd_flags: i32,
        status_flags: i32,
    ) -> Result<usize, Errno> {
        let console = crate::tty_io::is_console_node(rt, &path);
        let f_path = Some(Path {
            name: path,
            ext4: false,
        });
        let file = if console {
            alloc_file(ConsoleFile(VfsFile), f_path, status_flags)
        } else {
            alloc_file(VfsFile, f_path, status_flags)
        };
        rt.fd_install(file, fd_flags).map(|fd| fd as usize)
    }

    pub(super) fn sys_close(rt: &mut KernelSyscallRuntime, fd: i32) -> Result<usize, Errno> {
        rt.close_fd(fd).map(|()| 0)
    }

    pub(super) fn sys_faccessat(
        rt: &mut KernelSyscallRuntime,
        dirfd: i32,
        pathname: usize,
        mode: i32,
        _flags: i32,
    ) -> Result<usize, Errno> {
        let path = rt.resolve_at(dirfd, pathname)?;
        if crate::char_dev::lookup(&path).is_some() {
            return Ok(0);
        }
        if let Some(node) = selinuxfs_rel(&path) {
            return rt.stat_selinuxfs(node).map(|_| 0);
        }
        let mut perms = [""; 3];
        let mut n = 0;
        for (bit, perm) in [(4, "read"), (2, "write"), (1, "execute")] {
            if (mode & bit) != 0 {
                perms[n] = perm;
                n += 1;
            }
        }
        // `X_OK` on a directory means search.
        if (mode & 1) != 0 {
            if let Some(Ok(st)) = rt.vfs.as_ref().map(|vfs| vfs.stat(&path)) {
                if st.kind == NodeKind::Directory {
                    perms[n - 1] = "search";
                }
            }
        }
        rt.mac_path(&path, true, &perms[..n])?;
        if let Some(ref vfs) = rt.vfs {
            if vfs.stat(&path).is_ok() {
                return Ok(0);
            }
        }
        if let Some(ref mut backend) = *crate::ext4_file::RO_FS.lock() {
            if backend.stat_size(&path).is_some() {
                return Ok(0);
            }
        }
        Err(Errno::ENOENT)
    }

    pub(super) fn sys_ftruncate(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        length: isize,
    ) -> Result<usize, Errno> {
        if length < 0 {
            return Err(Errno::EINVAL);
        }
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        rt.ftruncate_fd(fd, length as usize)
    }

    pub(super) fn sys_fallocate(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        mode: i32,
        offset: isize,
        len: isize,
    ) -> Result<usize, Errno> {
        if offset < 0 || len <= 0 {
            return Err(Errno::EINVAL);
        }
        rt.with_file(fd, |rt, file| {
            file.f_op
                .fallocate(file, rt, fd, mode, offset as u64, len as u64)
                .map(|()| 0)
        })
    }

    pub(super) fn sys_fchdir(rt: &mut KernelSyscallRuntime, fd: i32) -> Result<usize, Errno> {
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let path = String::from(rt.fdget(fd)?.file.vfs_path().ok_or(Errno::ENOTDIR)?);
        let st = rt
            .vfs
            .as_ref()
            .ok_or(Errno::ENOENT)?
            .stat(&path)
            .map_err(vfs_to_errno)?;
        if st.kind != NodeKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        rt.mac_fd(fd, &["search"])?;
        rt.fs.lock().cwd = path;
        Ok(0)
    }

    pub(super) fn sys_chroot(rt: &mut KernelSyscallRuntime, ptr: usize) -> Result<usize, Errno> {
        if rt.cred.euid != 0 {
            return Err(Errno::EPERM);
        }
        rt.mac_capable(super::CAP_SYS_CHROOT)?;
        let path = rt.absolute(&rt.read_cstr(ptr, 256)?);
        let st = rt
            .vfs
            .as_ref()
            .ok_or(Errno::ENOENT)?
            .stat(&path)
            .map_err(vfs_to_errno)?;
        if st.kind != NodeKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        rt.mac_path(&path, true, &["search"])?;
        rt.fs.lock().root_dir = path;
        Ok(0)
    }

    pub(super) fn sys_truncate(
        rt: &mut KernelSyscallRuntime,
        path: usize,
        length: isize,
    ) -> Result<usize, Errno> {
        if length < 0 {
            return Err(Errno::EINVAL);
        }
        let p = rt.resolve_at(AT_FDCWD, path)?;
        rt.mac_path(&p, true, &["write"])?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.truncate(&p, length as u64).map_err(vfs_to_errno)?;
        Ok(0)
    }

    pub(super) fn sys_fchmod(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        mode: u32,
    ) -> Result<usize, Errno> {
        let path = match &rt.fdget(fd)?.file.f_path {
            Some(path) if path.ext4 => return Err(Errno::EROFS),
            Some(path) => path.name.clone(),
            None => return Ok(0),
        };
        rt.mac_fd(fd, &["setattr"])?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.chmod(&path, mode & 0o7777).map_err(vfs_to_errno)?;
        Ok(0)
    }

    pub(super) fn sys_fchmodat(
        rt: &mut KernelSyscallRuntime,
        dirfd: i32,
        pathname: usize,
        mode: u32,
        _flags: i32,
    ) -> Result<usize, Errno> {
        let path = rt.resolve_at(dirfd, pathname)?;
        rt.mac_path(&path, true, &["setattr"])?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.chmod(&path, mode & 0o7777).map_err(vfs_to_errno)?;
        Ok(0)
    }

    pub(super) fn sys_fchown(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        owner: u32,
        group: u32,
    ) -> Result<usize, Errno> {
        let path = match &rt.fdget(fd)?.file.f_path {
            Some(path) if path.ext4 => return Err(Errno::EROFS),
            Some(path) => path.name.clone(),
            None => return Ok(0),
        };
        let uid = (owner != u32::MAX).then_some(owner);
        let gid = (group != u32::MAX).then_some(group);
        if uid.is_some() {
            rt.mac_capable(super::CAP_CHOWN)?;
        }
        rt.mac_fd(fd, &["setattr"])?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.chown(&path, uid, gid).map_err(vfs_to_errno)?;
        Ok(0)
    }

    pub(super) fn sys_fchownat(
        rt: &mut KernelSyscallRuntime,
        dirfd: i32,
        pathname: usize,
        owner: u32,
        group: u32,
        flags: i32,
    ) -> Result<usize, Errno> {
        if (flags & AT_EMPTY_PATH) != 0 && pathname != 0 {
            let p = rt.read_cstr(pathname, 256)?;
            if p.is_empty() {
                return rt.sys_fchown(dirfd, owner, group);
            }
        }
        let path = rt.resolve_at(dirfd, pathname)?;
        let uid = (owner != u32::MAX).then_some(owner);
        let gid = (group != u32::MAX).then_some(group);
        if uid.is_some() {
            rt.mac_capable(super::CAP_CHOWN)?;
        }
        rt.mac_path(&path, (flags & AT_SYMLINK_NOFOLLOW) == 0, &["setattr"])?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
            vfs.lchown(&path, uid, gid).map_err(vfs_to_errno)?;
        } else {
            vfs.chown(&path, uid, gid).map_err(vfs_to_errno)?;
        }
        Ok(0)
    }

    impl KernelSyscallRuntime {
        /// Resizes a `memfd`- or writable-VFS-backed file descriptor (mirrors Linux `ftruncate`).
        pub fn ftruncate_fd(&mut self, fd: i32, length: usize) -> Result<usize, Errno> {
            self.with_file(fd, |rt, file| {
                file.f_op.setsize(file, rt, fd, length).map(|()| 0)
            })
        }
    }
}
