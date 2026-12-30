use super::ashmem_to_errno;
use super::file::{FdEntry, FdKind};
use super::namespace::vfs_to_errno;
use super::proc_attr::proc_attr_path;
use super::selinuxfs::selinuxfs_rel;
use super::{
    KernelSyscallRuntime, AT_EMPTY_PATH, AT_FDCWD, AT_SYMLINK_NOFOLLOW, FD_CLOEXEC, O_APPEND,
    O_CLOEXEC, O_NONBLOCK, O_RDONLY,
};
use crate::vfs::char_dev::chrdev;
use crate::vfs::{NodeKind, VfsError, ASHMEM_CHAR_RDEV};
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;

// Open / descriptor flags (Linux AArch64 ABI).
const O_ACCMODE: i32 = 0o3;
const O_WRONLY: i32 = 0o1;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_TRUNC: i32 = 0o1_000;
// AArch64 values; other architectures put `O_DIRECT` and `O_LARGEFILE` here.
const O_DIRECTORY: i32 = 0o40_000;
const O_NOFOLLOW: i32 = 0o100_000;
const O_PATH: i32 = 0o10_000_000;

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
    rt.seccomp_guard()?;
    let path = rt.resolve_at(dirfd, pathname)?;
    if path.starts_with("/proc/") && (path.ends_with("/maps") || path.ends_with("/smaps")) {
        crate::vfs::procfs::update_maps(rt.pid, rt.mm.lock().vmm.format_proc_maps());
    }
    if path.starts_with("/proc/") && path.ends_with("/mounts") {
        if let Some(vfs) = &rt.vfs {
            crate::vfs::procfs::update_mounts(vfs.format_mounts());
        }
    }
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

    if let Some(ns) = crate::nsproxy::open_ns_file(rt, &path) {
        let (kind, id) = ns?;
        return match rt.alloc_fd_from(0, FdKind::Namespace { kind, id }, fd_flags, 0) {
            Ok(fd) => Ok(fd as usize),
            Err(e) => {
                crate::nsproxy::NS_TABLES.lock().put(kind, id);
                Err(e)
            }
        };
    }

    if let Some(instance_id) = crate::binder_file::binder_lookup_instance(&path) {
        rt.mac_open(&path, true, read, write, append)?;
        let pid = rt.pid as i32;
        let euid = rt.cred.euid;
        crate::binder_file::binder_open_instance(instance_id, pid, euid)?;
        match rt.alloc_fd_from(
            0,
            FdKind::Binder {
                instance_id,
                offset: 0,
            },
            fd_flags,
            status_flags,
        ) {
            Ok(fd) => return Ok(fd as usize),
            Err(e) => {
                crate::binder_file::binder_dec_open_and_maybe_unregister(instance_id, pid);
                return Err(e);
            }
        }
    }

    if let Some((dir, attr)) = proc_attr_path(&path) {
        return rt.open_proc_attr(&path, dir, attr, read, write, fd_flags, status_flags);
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
                        return open_ashmem(rt, fd_flags, status_flags);
                    }
                    let has_driver = match st.kind {
                        NodeKind::CharDevice => chrdev(st.rdev).is_some(),
                        NodeKind::BlockDevice => false,
                        _ => true,
                    };
                    if !has_driver {
                        return Err(Errno::ENXIO);
                    }
                }
                if (flags & O_TRUNC) != 0 && st.kind == NodeKind::Regular {
                    let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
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

/// `/dev/ashmem` gives every open its own region.
fn open_ashmem(
    rt: &mut KernelSyscallRuntime,
    fd_flags: i32,
    status_flags: i32,
) -> Result<usize, Errno> {
    let id = crate::file::ASHMEM.lock().create().map_err(ashmem_to_errno)?;
    match rt.alloc_fd_from(0, FdKind::Ashmem { id, offset: 0 }, fd_flags, status_flags) {
        Ok(fd) => Ok(fd as usize),
        Err(e) => {
            let _ = crate::file::ASHMEM
                .lock()
                .close_with(id, crate::mm::pmm::pmm_free_frame);
            Err(e)
        }
    }
}

pub(super) fn sys_close(rt: &mut KernelSyscallRuntime, fd: i32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let entry = {
        let mut files = rt.files.lock();
        if fd < 0 || (fd as usize) >= files.fds.len() {
            return Err(Errno::EBADF);
        }
        let Some(entry) = files.fds[fd as usize].take() else {
            return Err(Errno::EBADF);
        };
        entry
    };
    rt.drop_fd_kind(entry.kind);
    Ok(0)
}

pub(super) fn sys_faccessat(
    rt: &mut KernelSyscallRuntime,
    dirfd: i32,
    pathname: usize,
    mode: i32,
    _flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let path = rt.resolve_at(dirfd, pathname)?;
    if crate::binder_file::binder_lookup_instance(&path).is_some() {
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
    let kind = match rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::Memfd { id, .. } => {
            let end = (offset as usize)
                .checked_add(len as usize)
                .ok_or(Errno::EFBIG)?;
            let cur = crate::memfd::MEMFDS.lock().size(id)?;
            if end > cur {
                crate::memfd::MEMFDS.lock().truncate(id, end)?;
            }
            Ok(0)
        }
        FdKind::VfsFile { path, .. } => {
            rt.mac_fd(fd, &["write"])?;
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
    let path = match rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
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
    rt.mac_fd(fd, &["search"])?;
    rt.fs.lock().cwd = path;
    Ok(0)
}

pub(super) fn sys_chroot(rt: &mut KernelSyscallRuntime, ptr: usize) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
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
    rt.seccomp_guard()?;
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
    rt.seccomp_guard()?;
    let path = match rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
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
    rt.seccomp_guard()?;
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
    rt.seccomp_guard()?;
    let path = match rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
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
        let kind = match self.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::Memfd { id, .. } => {
                crate::memfd::MEMFDS.lock().truncate(id, length)?;
                Ok(0)
            }
            FdKind::VfsFile { path, .. } => {
                self.mac_fd(fd, &["write"])?;
                let vfs = self.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                vfs.truncate(&path, length as u64).map_err(vfs_to_errno)?;
                Ok(0)
            }
            FdKind::Ext4File { .. } => Err(Errno::EROFS),
            _ => Err(Errno::EINVAL),
        }
    }
}
