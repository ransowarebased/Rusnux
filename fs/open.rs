use super::binder_file::binder_to_errno;
use super::file::{FdEntry, FdKind};
use super::namespace::vfs_to_errno;
use super::selinuxfs::is_known_selinux_node;
use super::{
    KernelSyscallRuntime, AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW, FD_CLOEXEC, O_APPEND,
    O_CLOEXEC, O_NONBLOCK, O_RDONLY, SELINUX_FS_PREFIX,
};
use crate::vfs::{NodeKind, VfsError};
use alloc::string::String;
use rusnux_ipc::binder::BinderError;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;

// Open / descriptor flags (Linux AArch64 ABI).
const O_ACCMODE: i32 = 0o3;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_TRUNC: i32 = 0o1_000;
const O_DIRECTORY: i32 = 0o200_000;
const O_NOFOLLOW: i32 = 0o400_000;

pub(super) fn sys_chdir(rt: &mut KernelSyscallRuntime, ptr: usize) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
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
    rt.cwd = path;
    Ok(0)
}

pub(super) fn sys_openat(
    rt: &mut KernelSyscallRuntime,
    dirfd: i32,
    pathname: usize,
    flags: i32,
    mode: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let path = rt.resolve_at(dirfd, pathname)?;
    let fd_flags = if (flags & O_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let status_flags = flags & (O_NONBLOCK | O_APPEND);

    if let Some(domain) = KernelSyscallRuntime::parse_binder_domain(&path) {
        let pid = rt.pid as i32;
        let euid = rt.euid;
        let idx = KernelSyscallRuntime::binder_index(domain);
        {
            let ctx = rt.ensure_binder_ctx(domain);
            match ctx.register_process_with_euid(pid, euid) {
                Ok(()) | Err(BinderError::ProcessAlreadyExists) => {}
                Err(e) => return Err(binder_to_errno(e)),
            }
        }
        rt.binders_open[idx] = rt.binders_open[idx].saturating_add(1);
        match rt.alloc_fd_from(
            0,
            FdKind::Binder { domain, offset: 0 },
            fd_flags,
            status_flags,
        ) {
            Ok(fd) => return Ok(fd as usize),
            Err(e) => {
                rt.binders_open[idx] = rt.binders_open[idx].saturating_sub(1);
                if rt.binders_open[idx] == 0 {
                    if let Some(ref mut ctx) = rt.binders[idx] {
                        let _ = ctx.unregister_process(pid);
                    }
                }
                return Err(e);
            }
        }
    }

    if path == "/dev/ashmem" {
        let id = rt.ashmem.create()?;
        match rt.alloc_fd_from(0, FdKind::Ashmem { id, offset: 0 }, fd_flags, status_flags) {
            Ok(fd) => return Ok(fd as usize),
            Err(e) => {
                rt.ashmem.close(id);
                return Err(e);
            }
        }
    }

    if let Some(node) = path.strip_prefix(SELINUX_FS_PREFIX) {
        if !is_known_selinux_node(node) {
            return Err(Errno::ENOENT);
        }
        let fd = rt.alloc_fd_from(
            0,
            FdKind::SelinuxNode {
                name: String::from(node),
                offset: 0,
            },
            fd_flags,
            status_flags,
        )?;
        return Ok(fd as usize);
    }

    let vfs_err = if let Some(ref vfs) = rt.vfs {
        let nofollow = (flags & O_NOFOLLOW) != 0;
        let stat_res = if nofollow {
            vfs.lstat(&path)
        } else {
            vfs.stat(&path)
        };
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
                if (flags & O_TRUNC) != 0 && st.kind == NodeKind::Regular {
                    vfs.truncate(&path, 0).map_err(vfs_to_errno)?;
                }
                let fd = rt.alloc_fd_from(
                    0,
                    FdKind::VfsFile { path, offset: 0 },
                    fd_flags,
                    status_flags,
                )?;
                return Ok(fd as usize);
            }
            Err(VfsError::NotFound) if (flags & O_CREAT) != 0 => {
                let create_mode = (mode & 0o7777) & !rt.umask;
                let excl = (flags & O_EXCL) != 0;
                vfs.create(&path, create_mode, excl).map_err(vfs_to_errno)?;
                let fd = rt.alloc_fd_from(
                    0,
                    FdKind::VfsFile { path, offset: 0 },
                    fd_flags,
                    status_flags,
                )?;
                return Ok(fd as usize);
            }
            Err(e) => Some(vfs_to_errno(e)),
        }
    } else {
        None
    };

    if let Some(ref mut backend) = rt.ro_fs {
        let is_write = (flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC)) != 0;
        if let Some(_size) = backend.stat_size(&path) {
            if is_write {
                return Err(Errno::EROFS);
            }
            let fd = rt.alloc_fd_from(
                0,
                FdKind::Ext4File { path, offset: 0 },
                fd_flags,
                status_flags,
            )?;
            return Ok(fd as usize);
        }
        if (flags & O_CREAT) != 0 {
            return Err(Errno::EROFS);
        }
    }

    Err(vfs_err.unwrap_or(Errno::ENOENT))
}

pub(super) fn sys_close(rt: &mut KernelSyscallRuntime, fd: i32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 || (fd as usize) >= rt.fds.len() {
        return Err(Errno::EBADF);
    }
    let Some(entry) = rt.fds[fd as usize].take() else {
        return Err(Errno::EBADF);
    };
    rt.drop_fd_kind(entry.kind);
    Ok(0)
}

pub(super) fn sys_faccessat(
    rt: &mut KernelSyscallRuntime,
    dirfd: i32,
    pathname: usize,
    _mode: i32,
    _flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let path = rt.resolve_at(dirfd, pathname)?;
    if KernelSyscallRuntime::parse_binder_domain(&path).is_some() || path == "/dev/ashmem" {
        return Ok(0);
    }
    if let Some(node) = path.strip_prefix(SELINUX_FS_PREFIX) {
        return if is_known_selinux_node(node) {
            Ok(0)
        } else {
            Err(Errno::ENOENT)
        };
    }
    if let Some(ref vfs) = rt.vfs {
        if vfs.stat(&path).is_ok() {
            return Ok(0);
        }
    }
    if let Some(ref mut backend) = rt.ro_fs {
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
    rt.seccomp_guard()?;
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
    rt.seccomp_guard()?;
    if offset < 0 || len <= 0 {
        return Err(Errno::EINVAL);
    }
    let kind = match rt.fds.get(fd as usize).and_then(Option::as_ref) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::Memfd { id, .. } => {
            let end = (offset as usize)
                .checked_add(len as usize)
                .ok_or(Errno::EFBIG)?;
            let cur = rt.memfds.size(id)?;
            if end > cur {
                rt.memfds.truncate(id, end)?;
            }
            Ok(0)
        }
        FdKind::VfsFile { path, .. } => {
            if mode != 0 && mode != 1 {
                return Err(Errno::EOPNOTSUPP);
            }
            let end = (offset as u64)
                .checked_add(len as u64)
                .ok_or(Errno::EFBIG)?;
            let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
            let cur = vfs.stat(&path).map_err(vfs_to_errno)?.size;
            // mode == 0 grows the file; mode == 1 (FALLOC_FL_KEEP_SIZE) keeps logical size.
            if mode == 0 && end > cur {
                vfs.truncate(&path, end).map_err(vfs_to_errno)?;
            }
            Ok(0)
        }
        FdKind::Ext4File { .. } => Err(Errno::EROFS),
        _ => Err(Errno::EOPNOTSUPP),
    }
}

pub(super) fn sys_fchdir(rt: &mut KernelSyscallRuntime, fd: i32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    let path = match rt.fds.get(fd as usize).and_then(Option::as_ref) {
        Some(FdEntry {
            kind: FdKind::VfsFile { path, .. },
            ..
        }) => path.clone(),
        Some(_) => return Err(Errno::ENOTDIR),
        None => return Err(Errno::EBADF),
    };
    let st = rt
        .vfs
        .as_ref()
        .ok_or(Errno::ENOENT)?
        .stat(&path)
        .map_err(vfs_to_errno)?;
    if st.kind != NodeKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    rt.cwd = path;
    Ok(0)
}

pub(super) fn sys_chroot(rt: &mut KernelSyscallRuntime, ptr: usize) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.euid != 0 {
        return Err(Errno::EPERM);
    }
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
    rt.posix.root_dir = path;
    Ok(0)
}

pub(super) fn sys_truncate(
    rt: &mut KernelSyscallRuntime,
    path: usize,
    length: isize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if length < 0 {
        return Err(Errno::EINVAL);
    }
    let p = rt.resolve_at(AT_FDCWD, path)?;
    let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
    vfs.truncate(&p, length as u64).map_err(vfs_to_errno)?;
    Ok(0)
}

pub(super) fn sys_fchmod(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    mode: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let path = match rt.fds.get(fd as usize).and_then(Option::as_ref) {
        Some(FdEntry {
            kind: FdKind::VfsFile { path, .. },
            ..
        }) => path.clone(),
        Some(FdEntry {
            kind: FdKind::Ext4File { .. },
            ..
        }) => return Err(Errno::EROFS),
        Some(_) => return Ok(0),
        None => return Err(Errno::EBADF),
    };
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
    rt.seccomp_guard()?;
    let path = rt.resolve_at(dirfd, pathname)?;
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
    rt.seccomp_guard()?;
    let path = match rt.fds.get(fd as usize).and_then(Option::as_ref) {
        Some(FdEntry {
            kind: FdKind::VfsFile { path, .. },
            ..
        }) => path.clone(),
        Some(FdEntry {
            kind: FdKind::Ext4File { .. },
            ..
        }) => return Err(Errno::EROFS),
        Some(_) => return Ok(0),
        None => return Err(Errno::EBADF),
    };
    let uid = (owner != u32::MAX).then_some(owner);
    let gid = (group != u32::MAX).then_some(group);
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
    rt.seccomp_guard()?;
    if (flags & AT_EMPTY_PATH) != 0 && pathname != 0 {
        let p = rt.read_cstr(pathname, 256)?;
        if p.is_empty() {
            return rt.sys_fchown(dirfd, owner, group);
        }
    }
    let path = rt.resolve_at(dirfd, pathname)?;
    let uid = (owner != u32::MAX).then_some(owner);
    let gid = (group != u32::MAX).then_some(group);
    let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
    if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
        vfs.lchown(&path, uid, gid).map_err(vfs_to_errno)?;
    } else {
        vfs.chown(&path, uid, gid).map_err(vfs_to_errno)?;
    }
    Ok(0)
}

pub(super) fn sys_close_range(
    rt: &mut KernelSyscallRuntime,
    first: u32,
    last: u32,
    flags: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if first > last {
        return Err(Errno::EINVAL);
    }
    let cloexec_only = (flags & 4) != 0; // CLOSE_RANGE_CLOEXEC
    let start = first as usize;
    let end = (last as usize).min(rt.fds.len().saturating_sub(1));
    if start <= end {
        for fd in start..=end {
            if cloexec_only {
                if let Some(Some(entry)) = rt.fds.get_mut(fd) {
                    entry.fd_flags |= FD_CLOEXEC;
                }
            } else if let Some(entry) = rt.fds.get_mut(fd).and_then(Option::take) {
                rt.drop_fd_kind(entry.kind);
            }
        }
    }
    Ok(0)
}

impl KernelSyscallRuntime {
    /// Resizes a `memfd`- or writable-VFS-backed file descriptor (mirrors Linux `ftruncate`).
    pub fn ftruncate_fd(&mut self, fd: i32, length: usize) -> Result<usize, Errno> {
        let kind = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::Memfd { id, .. } => {
                self.memfds.truncate(id, length)?;
                Ok(0)
            }
            FdKind::VfsFile { path, .. } => {
                let vfs = self.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                vfs.truncate(&path, length as u64).map_err(vfs_to_errno)?;
                Ok(0)
            }
            FdKind::Ext4File { .. } => Err(Errno::EROFS),
            _ => Err(Errno::EINVAL),
        }
    }
}
