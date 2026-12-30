shared_operations! {
    use alloc::string::{String, ToString};

    pub fn absolute(path: &str, cwd: impl FnOnce() -> String) -> String {
        if path.is_empty() {
            return String::new();
        }
        let mut out = if path.starts_with('/') {
            String::new()
        } else {
            cwd()
        };
        for component in path.split('/') {
            match component {
                "" | "." => (),
                ".." => out.truncate(out.rfind('/').unwrap_or(0)),
                name => {
                    if out != "/" {
                        out.push('/');
                    }
                    out.push_str(name);
                }
            }
        }
        if out.is_empty() {
            "/".to_string()
        } else {
            out
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn resolves_relative_components_and_clamps_at_root() {
            assert_eq!(absolute(".././x//y", || "/a/b".into()), "/a/x/y");
            assert_eq!(absolute("/../../z", || panic!()), "/z");
            assert_eq!(absolute("", || panic!()), "");
        }
    }
}

task_operations! {
    use super::namespace::vfs_to_errno;
    use super::{KernelSyscallRuntime, AT_FDCWD, S_IFCHR, S_IFIFO, S_IFREG, S_IFSOCK};
    use crate::vfs::NodeKind;
    use alloc::string::String;
    use rusnux_linux_compat::errno::Errno;

    const AT_REMOVEDIR: i32 = 0x200;
    const RENAME_NOREPLACE: u32 = 1;
    const S_IFMT: u32 = 0o170_000;
    const S_IFDIR: u32 = 0o040_000;
    const S_IFBLK: u32 = 0o060_000;

    pub(super) fn sys_mkdirat(
        rt: &mut KernelSyscallRuntime,
        dirfd: i32,
        pathname: usize,
        mode: u32,
    ) -> Result<usize, Errno> {
        let path = rt.resolve_at(dirfd, pathname)?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        if vfs.lstat(&path).is_ok() {
            return Err(Errno::EEXIST);
        }
        let label = rt.mac_create(&path, NodeKind::Directory, &[])?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        let umask = rt.fs.lock().umask;
        vfs.mkdir(&path, (mode & 0o7777) & !umask)
            .map_err(vfs_to_errno)?;
        rt.label_created(&path, label)?;
        Ok(0)
    }

    pub(super) fn sys_unlinkat(
        rt: &mut KernelSyscallRuntime,
        dirfd: i32,
        pathname: usize,
        flags: i32,
    ) -> Result<usize, Errno> {
        if (flags & !AT_REMOVEDIR) != 0 {
            return Err(Errno::EINVAL);
        }
        let path = rt.resolve_at(dirfd, pathname)?;
        rt.mac_unlink(&path, (flags & AT_REMOVEDIR) != 0)?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        if (flags & AT_REMOVEDIR) != 0 {
            vfs.rmdir(&path).map_err(vfs_to_errno)?;
        } else {
            vfs.unlink(&path).map_err(vfs_to_errno)?;
        }
        Ok(0)
    }

    pub(super) fn sys_renameat2(
        rt: &mut KernelSyscallRuntime,
        olddirfd: i32,
        oldpath: usize,
        newdirfd: i32,
        newpath: usize,
        flags: u32,
    ) -> Result<usize, Errno> {
        if (flags & !RENAME_NOREPLACE) != 0 {
            return Err(Errno::EINVAL);
        }
        let old = rt.resolve_at(olddirfd, oldpath)?;
        let new = rt.resolve_at(newdirfd, newpath)?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        if (flags & RENAME_NOREPLACE) != 0 && vfs.lstat(&new).is_ok() {
            return Err(Errno::EEXIST);
        }
        rt.mac_rename(&old, &new)?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.rename(&old, &new).map_err(vfs_to_errno)?;
        Ok(0)
    }

    pub(super) fn sys_symlinkat(
        rt: &mut KernelSyscallRuntime,
        target: usize,
        newdirfd: i32,
        linkpath: usize,
    ) -> Result<usize, Errno> {
        let tgt = rt.read_cstr(target, 256)?;
        if tgt.is_empty() {
            return Err(Errno::ENOENT);
        }
        let link = rt.resolve_at(newdirfd, linkpath)?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        if vfs.lstat(&link).is_ok() {
            return Err(Errno::EEXIST);
        }
        let label = rt.mac_create(&link, NodeKind::Symlink, &[])?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.symlink(&tgt, &link).map_err(vfs_to_errno)?;
        rt.label_created(&link, label)?;
        Ok(0)
    }

    pub(super) fn sys_linkat(
        rt: &mut KernelSyscallRuntime,
        olddirfd: i32,
        oldpath: usize,
        newdirfd: i32,
        newpath: usize,
        _flags: i32,
    ) -> Result<usize, Errno> {
        let old = rt.resolve_at(olddirfd, oldpath)?;
        let new = rt.resolve_at(newdirfd, newpath)?;
        rt.mac_link(&old, &new)?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.link(&old, &new).map_err(vfs_to_errno)?;
        Ok(0)
    }

    pub(super) fn sys_mknodat(
        rt: &mut KernelSyscallRuntime,
        dirfd: i32,
        pathname: usize,
        mode: u32,
        dev: u64,
    ) -> Result<usize, Errno> {
        let path = rt.resolve_at(dirfd, pathname)?;
        let kind = match mode & S_IFMT {
            0 | S_IFREG => NodeKind::Regular,
            S_IFIFO => NodeKind::Fifo,
            S_IFCHR => NodeKind::CharDevice,
            S_IFBLK => NodeKind::BlockDevice,
            S_IFSOCK => NodeKind::Socket,
            S_IFDIR => NodeKind::Directory,
            _ => return Err(Errno::EINVAL),
        };
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        if vfs.lstat(&path).is_ok() {
            return Err(Errno::EEXIST);
        }
        if matches!(kind, NodeKind::CharDevice | NodeKind::BlockDevice) {
            rt.mac_capable(super::CAP_MKNOD)?;
        }
        let label = rt.mac_create(&path, kind, &[])?;
        let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
        let umask = rt.fs.lock().umask;
        vfs.mknod(&path, kind, (mode & 0o7777) & !umask, dev)
            .map_err(vfs_to_errno)?;
        rt.label_created(&path, label)?;
        Ok(0)
    }

    impl KernelSyscallRuntime {
        pub(super) fn absolute(&self, path: &str) -> String {
            rusnux_fs::namei::absolute(path, || self.fs.lock().cwd.clone())
        }
        /// Resolve relative *at paths against the caller's open directory.
        pub(super) fn resolve_at(&self, dirfd: i32, pathname: usize) -> Result<String, Errno> {
            let name = self.read_cstr(pathname, 1024)?;
            if name.is_empty() {
                return Err(Errno::ENOENT);
            }
            if dirfd == AT_FDCWD || name.starts_with('/') {
                return Ok(self.absolute(&name));
            }
            let file = self.fget(dirfd)?;
            let path = file.vfs_path().ok_or(Errno::ENOTDIR)?;
            let stat = self
                .vfs
                .as_ref()
                .ok_or(Errno::ENOENT)?
                .stat(path)
                .map_err(vfs_to_errno)?;
            if stat.kind != NodeKind::Directory {
                return Err(Errno::ENOTDIR);
            }
            Ok(self.absolute(&alloc::format!("{path}/{name}")))
        }
    }
}
