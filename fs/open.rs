//! `open(2)` and the calls that change a file by path or descriptor (Linux `fs/open.c`).

use crate::char_dev::device_ops;
use crate::ext4_file::{Ext4File, RO_FS};
use crate::internal::Current;
use crate::namei::{absolute_path, resolve_at};
use crate::namespace::vfs_to_errno;
use crate::proc_attr::{open_proc_attr, proc_attr_path, ProcAttrOpen};
use crate::vfs::{NodeKind, VfsError};
use crate::vfs_file::VfsFile;
use alloc::string::String;
use alloc::sync::Arc;
use rusnux_arch::abi::fcntl::*;
use rusnux_linux::file::alloc_file;
use rusnux_linux::fs::{File, Path};
use rusnux_linux::uaccess;
use rusnux_security::selinux::hooks::MacHooks;
use rusnux_security::selinux::selinuxfs_vfs::{self, selinuxfs_rel};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::linux::capability::{CAP_CHOWN, CAP_SYS_CHROOT};

/// Descriptor and file flags that `open(2)` derives from its `flags`.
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

/// `chdir(2)`.
pub fn sys_chdir<C: Current>(rt: &mut C, ptr: usize) -> Result<usize, Errno> {
    let path = absolute_path(rt, &uaccess::copy_cstr_from_user(ptr, 256)?);
    let st = rt
        .vfs()
        .ok_or(Errno::ENOENT)?
        .stat(&path)
        .map_err(vfs_to_errno)?;
    if st.kind != NodeKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    rt.mac_path(&path, true, &["search"])?;
    rt.fs().lock().cwd = path;
    Ok(0)
}

/// `openat(2)`.
pub fn sys_openat<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    flags: i32,
    mode: u32,
) -> Result<usize, Errno> {
    let path = resolve_at(rt, dirfd, pathname)?;
    if path.starts_with("/proc/") && (path.ends_with("/maps") || path.ends_with("/smaps")) {
        crate::procfs::update_maps(rt.current_pid(), rt.mm().lock().vmm.format_proc_maps());
    }
    if path.starts_with("/proc/") && (path.ends_with("/mounts") || path.ends_with("/mountinfo")) {
        if let Some(vfs) = rt.vfs() {
            crate::procfs::update_mounts(vfs.format_mounts());
            crate::procfs::update_mountinfo(vfs.format_mountinfo());
        }
    }
    let OpenFlags {
        fd_flags,
        status_flags,
        read,
        write,
        append,
    } = OpenFlags::parse(flags);
    if let Some(file) = rt.open_ns_file(&path) {
        return rt
            .fd_install(file?, fd_flags)
            .and_then(|fd| usize::try_from(fd).map_err(|_| Errno::EBADF));
    }

    if let Some((driver, instance_id)) = C::cdev_lookup(&path) {
        rt.mac_open(&path, true, read, write, append)?;
        return (driver.open)(rt, instance_id, fd_flags, status_flags);
    }

    if let Some((dir, attr)) = proc_attr_path(&path) {
        return open_proc_attr(
            rt,
            ProcAttrOpen {
                path: &path,
                dir,
                attr,
                read,
                write,
                fd_flags,
                status_flags,
            },
        );
    }

    if let Some(node) = selinuxfs_rel(&path) {
        return selinuxfs_vfs::open_selinuxfs(rt, node, read, write, fd_flags, status_flags);
    }

    let nofollow = (flags & O_NOFOLLOW) != 0;
    let stat_res = rt.vfs().map(|vfs| {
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
                    if st.kind == NodeKind::CharDevice {
                        if let Some(result) = rt.open_misc(st.rdev, fd_flags, status_flags) {
                            return result;
                        }
                    }
                    if device_ops(&st).is_err() {
                        return Err(Errno::ENXIO);
                    }
                }
                if (flags & O_TRUNC) != 0 && st.kind == NodeKind::Regular {
                    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
                    vfs.truncate(&path, 0).map_err(vfs_to_errno)?;
                }
                return install_vfs_file(rt, path, fd_flags, status_flags);
            }
            Err(VfsError::NotFound) if (flags & O_CREAT) != 0 => {
                let create_mode = (mode & 0o7777) & !rt.fs().lock().umask;
                let excl = (flags & O_EXCL) != 0;
                let perms: &[&str] = match (read, write) {
                    (true, true) => &["open", "read", "write"],
                    (false, true) => &["open", "write"],
                    _ => &["open", "read"],
                };
                let label = rt.mac_create(&path, NodeKind::Regular, perms)?;
                let vfs = rt.vfs().ok_or(Errno::EROFS)?;
                vfs.create(&path, create_mode, excl).map_err(vfs_to_errno)?;
                rt.label_created(&path, label)?;
                return install_vfs_file(rt, path, fd_flags, status_flags);
            }
            Err(e) => Some(vfs_to_errno(e)),
        }
    } else {
        None
    };

    if let Some(found) = RO_FS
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
            return rt
                .fd_install(file, fd_flags)
                .and_then(|fd| usize::try_from(fd).map_err(|_| Errno::EBADF));
        }
        if (flags & O_CREAT) != 0 {
            return Err(Errno::EROFS);
        }
    }

    Err(vfs_err.unwrap_or(Errno::ENOENT))
}

/// Install a file opened by path on the VFS; the console nodes get the
/// terminal's operations.
fn install_vfs_file<C: Current>(
    rt: &mut C,
    path: String,
    fd_flags: i32,
    status_flags: i32,
) -> Result<usize, Errno> {
    let console = rt.console_file_ops(&path);
    let f_path = Some(Path {
        name: path,
        ext4: false,
    });
    let file = match console {
        Some(f_op) => Arc::new(File::new(f_op, f_path, status_flags)),
        None => alloc_file(VfsFile, f_path, status_flags),
    };
    rt.fd_install(file, fd_flags)
        .and_then(|fd| usize::try_from(fd).map_err(|_| Errno::EBADF))
}

/// `close(2)`.
pub fn sys_close<C: Current>(rt: &mut C, fd: i32) -> Result<usize, Errno> {
    rt.close_fd(fd).map(|()| 0)
}

/// `faccessat(2)`.
pub fn sys_faccessat<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    mode: i32,
    _flags: i32,
) -> Result<usize, Errno> {
    let path = resolve_at(rt, dirfd, pathname)?;
    if C::cdev_lookup(&path).is_some() {
        return Ok(0);
    }
    if let Some(node) = selinuxfs_rel(&path) {
        return selinuxfs_vfs::stat_selinuxfs(rt, node).map(|_| 0);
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
        if let Some(Ok(st)) = rt.vfs().map(|vfs| vfs.stat(&path)) {
            if st.kind == NodeKind::Directory {
                perms[n - 1] = "search";
            }
        }
    }
    rt.mac_path(&path, true, &perms[..n])?;
    if let Some(vfs) = rt.vfs() {
        if vfs.stat(&path).is_ok() {
            return Ok(0);
        }
    }
    if let Some(ref mut backend) = *RO_FS.lock() {
        if backend.stat_size(&path).is_some() {
            return Ok(0);
        }
    }
    Err(Errno::ENOENT)
}

/// `ftruncate(2)`.
pub fn sys_ftruncate<C: Current>(rt: &mut C, fd: i32, length: isize) -> Result<usize, Errno> {
    let length = usize::try_from(length).map_err(|_| Errno::EINVAL)?;
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    ftruncate_fd(rt, fd, length)
}

/// `fallocate(2)`.
pub fn sys_fallocate<C: Current>(
    rt: &mut C,
    fd: i32,
    mode: i32,
    offset: isize,
    len: isize,
) -> Result<usize, Errno> {
    let offset = u64::try_from(offset).map_err(|_| Errno::EINVAL)?;
    let len = u64::try_from(len).map_err(|_| Errno::EINVAL)?;
    if len == 0 {
        return Err(Errno::EINVAL);
    }
    rt.with_file(fd, |rt, file| {
        file.f_op
            .fallocate(file, rt, fd, mode, offset, len)
            .map(|()| 0)
    })
}

/// `fchdir(2)`.
pub fn sys_fchdir<C: Current>(rt: &mut C, fd: i32) -> Result<usize, Errno> {
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    let path = String::from(rt.fdget(fd)?.file.vfs_path().ok_or(Errno::ENOTDIR)?);
    let st = rt
        .vfs()
        .ok_or(Errno::ENOENT)?
        .stat(&path)
        .map_err(vfs_to_errno)?;
    if st.kind != NodeKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    rt.mac_fd(fd, &["search"])?;
    rt.fs().lock().cwd = path;
    Ok(0)
}

/// `chroot(2)`.
pub fn sys_chroot<C: Current>(rt: &mut C, ptr: usize) -> Result<usize, Errno> {
    if rt.euid() != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(CAP_SYS_CHROOT)?;
    let path = absolute_path(rt, &uaccess::copy_cstr_from_user(ptr, 256)?);
    let st = rt
        .vfs()
        .ok_or(Errno::ENOENT)?
        .stat(&path)
        .map_err(vfs_to_errno)?;
    if st.kind != NodeKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    rt.mac_path(&path, true, &["search"])?;
    rt.fs().lock().root_dir = path;
    Ok(0)
}

/// `truncate(2)`.
pub fn sys_truncate<C: Current>(rt: &mut C, path: usize, length: isize) -> Result<usize, Errno> {
    let length = u64::try_from(length).map_err(|_| Errno::EINVAL)?;
    let p = resolve_at(rt, AT_FDCWD, path)?;
    rt.mac_path(&p, true, &["write"])?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    vfs.truncate(&p, length).map_err(vfs_to_errno)?;
    Ok(0)
}

/// `fchmod(2)`.
pub fn sys_fchmod<C: Current>(rt: &mut C, fd: i32, mode: u32) -> Result<usize, Errno> {
    let path = match &rt.fdget(fd)?.file.f_path {
        Some(path) if path.ext4 => return Err(Errno::EROFS),
        Some(path) => path.name.clone(),
        None => return Ok(0),
    };
    rt.mac_fd(fd, &["setattr"])?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    vfs.chmod(&path, mode & 0o7777).map_err(vfs_to_errno)?;
    Ok(0)
}

/// `fchmodat(2)`.
pub fn sys_fchmodat<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    mode: u32,
) -> Result<usize, Errno> {
    sys_fchmodat2(rt, dirfd, pathname, mode, 0)
}

/// `fchmodat2(2)`.
pub fn sys_fchmodat2<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    mode: u32,
    flags: i32,
) -> Result<usize, Errno> {
    if (flags & !(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0 {
        return Err(Errno::EINVAL);
    }
    if (flags & AT_EMPTY_PATH) != 0 && uaccess::copy_cstr_from_user(pathname, 256)?.is_empty() {
        return sys_fchmod(rt, dirfd, mode);
    }
    let path = resolve_at(rt, dirfd, pathname)?;
    let follow = (flags & AT_SYMLINK_NOFOLLOW) == 0;
    rt.mac_path(&path, follow, &["setattr"])?;
    // Symbolic links have no mode of their own.
    if !follow {
        let vfs = rt.vfs().ok_or(Errno::EROFS)?;
        if vfs.lstat(&path).map_err(vfs_to_errno)?.kind == NodeKind::Symlink {
            return Err(Errno::EOPNOTSUPP);
        }
    }
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    vfs.chmod(&path, mode & 0o7777).map_err(vfs_to_errno)?;
    Ok(0)
}

/// `fchown(2)`.
pub fn sys_fchown<C: Current>(rt: &mut C, fd: i32, owner: u32, group: u32) -> Result<usize, Errno> {
    let path = match &rt.fdget(fd)?.file.f_path {
        Some(path) if path.ext4 => return Err(Errno::EROFS),
        Some(path) => path.name.clone(),
        None => return Ok(0),
    };
    let uid = (owner != u32::MAX).then_some(owner);
    let gid = (group != u32::MAX).then_some(group);
    if uid.is_some() {
        rt.mac_capable(CAP_CHOWN)?;
    }
    rt.mac_fd(fd, &["setattr"])?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    vfs.chown(&path, uid, gid).map_err(vfs_to_errno)?;
    Ok(0)
}

/// `fchownat(2)`.
pub fn sys_fchownat<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    owner: u32,
    group: u32,
    flags: i32,
) -> Result<usize, Errno> {
    if (flags & AT_EMPTY_PATH) != 0 && pathname != 0 {
        let p = uaccess::copy_cstr_from_user(pathname, 256)?;
        if p.is_empty() {
            return sys_fchown(rt, dirfd, owner, group);
        }
    }
    let path = resolve_at(rt, dirfd, pathname)?;
    let uid = (owner != u32::MAX).then_some(owner);
    let gid = (group != u32::MAX).then_some(group);
    if uid.is_some() {
        rt.mac_capable(CAP_CHOWN)?;
    }
    rt.mac_path(&path, (flags & AT_SYMLINK_NOFOLLOW) == 0, &["setattr"])?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
        vfs.lchown(&path, uid, gid).map_err(vfs_to_errno)?;
    } else {
        vfs.chown(&path, uid, gid).map_err(vfs_to_errno)?;
    }
    Ok(0)
}

/// Resizes a `memfd` or writable VFS file, as `ftruncate(2)`.
pub fn ftruncate_fd<C: Current>(rt: &mut C, fd: i32, length: usize) -> Result<usize, Errno> {
    rt.with_file(fd, |rt, file| {
        file.f_op.setsize(file, rt, fd, length).map(|()| 0)
    })
}
