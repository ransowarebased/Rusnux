//! Path names and the calls that create, link and remove them (Linux `fs/namei.c`).

use crate::internal::Current;
use crate::namespace::vfs_to_errno;
use crate::vfs::NodeKind;
use alloc::string::{String, ToString};
use rusnux_arch::abi::fcntl::{AT_FDCWD, AT_REMOVEDIR, RENAME_NOREPLACE};
use rusnux_linux::uaccess;
use rusnux_security::selinux::hooks::MacHooks;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::linux::capability::CAP_MKNOD;
use rusnux_uapi::linux::stat::{S_IFCHR, S_IFIFO, S_IFREG, S_IFSOCK};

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

/// [`absolute`] against the working directory of the caller.
pub fn absolute_path<C: Current>(rt: &C, path: &str) -> String {
    absolute(path, || rt.fs().lock().cwd.clone())
}

/// Resolve relative *at paths against the caller's open directory.
pub fn resolve_at<C: Current>(rt: &C, dirfd: i32, pathname: usize) -> Result<String, Errno> {
    let name = uaccess::copy_cstr_from_user(pathname, 1024)?;
    if name.is_empty() {
        return Err(Errno::ENOENT);
    }
    if dirfd == AT_FDCWD || name.starts_with('/') {
        return Ok(absolute_path(rt, &name));
    }
    let file = rt.fget(dirfd)?;
    let path = file.vfs_path().ok_or(Errno::ENOTDIR)?;
    let stat = rt
        .vfs()
        .ok_or(Errno::ENOENT)?
        .stat(path)
        .map_err(vfs_to_errno)?;
    if stat.kind != NodeKind::Directory {
        return Err(Errno::ENOTDIR);
    }
    Ok(absolute_path(rt, &alloc::format!("{path}/{name}")))
}

const S_IFMT: u32 = 0o170_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFBLK: u32 = 0o060_000;

/// `mkdirat(2)`.
pub fn sys_mkdirat<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    mode: u32,
) -> Result<usize, Errno> {
    let path = resolve_at(rt, dirfd, pathname)?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    if vfs.lstat(&path).is_ok() {
        return Err(Errno::EEXIST);
    }
    let label = rt.mac_create(&path, NodeKind::Directory, &[])?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    let umask = rt.fs().lock().umask;
    vfs.mkdir(&path, (mode & 0o7777) & !umask)
        .map_err(vfs_to_errno)?;
    rt.label_created(&path, label)?;
    Ok(0)
}

/// `unlinkat(2)`.
pub fn sys_unlinkat<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    flags: i32,
) -> Result<usize, Errno> {
    if (flags & !AT_REMOVEDIR) != 0 {
        return Err(Errno::EINVAL);
    }
    let path = resolve_at(rt, dirfd, pathname)?;
    rt.mac_unlink(&path, (flags & AT_REMOVEDIR) != 0)?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    if (flags & AT_REMOVEDIR) != 0 {
        vfs.rmdir(&path).map_err(vfs_to_errno)?;
    } else {
        vfs.unlink(&path).map_err(vfs_to_errno)?;
    }
    Ok(0)
}

/// `renameat2(2)`.
pub fn sys_renameat2<C: Current>(
    rt: &mut C,
    olddirfd: i32,
    oldpath: usize,
    newdirfd: i32,
    newpath: usize,
    flags: u32,
) -> Result<usize, Errno> {
    if (flags & !RENAME_NOREPLACE) != 0 {
        return Err(Errno::EINVAL);
    }
    let old = resolve_at(rt, olddirfd, oldpath)?;
    let new = resolve_at(rt, newdirfd, newpath)?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    if (flags & RENAME_NOREPLACE) != 0 && vfs.lstat(&new).is_ok() {
        return Err(Errno::EEXIST);
    }
    rt.mac_rename(&old, &new)?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    vfs.rename(&old, &new).map_err(vfs_to_errno)?;
    Ok(0)
}

/// `symlinkat(2)`.
pub fn sys_symlinkat<C: Current>(
    rt: &mut C,
    target: usize,
    newdirfd: i32,
    linkpath: usize,
) -> Result<usize, Errno> {
    let tgt = uaccess::copy_cstr_from_user(target, 256)?;
    if tgt.is_empty() {
        return Err(Errno::ENOENT);
    }
    let link = resolve_at(rt, newdirfd, linkpath)?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    if vfs.lstat(&link).is_ok() {
        return Err(Errno::EEXIST);
    }
    let label = rt.mac_create(&link, NodeKind::Symlink, &[])?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    vfs.symlink(&tgt, &link).map_err(vfs_to_errno)?;
    rt.label_created(&link, label)?;
    Ok(0)
}

/// `linkat(2)`.
pub fn sys_linkat<C: Current>(
    rt: &mut C,
    olddirfd: i32,
    oldpath: usize,
    newdirfd: i32,
    newpath: usize,
    _flags: i32,
) -> Result<usize, Errno> {
    let old = resolve_at(rt, olddirfd, oldpath)?;
    let new = resolve_at(rt, newdirfd, newpath)?;
    rt.mac_link(&old, &new)?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    vfs.link(&old, &new).map_err(vfs_to_errno)?;
    Ok(0)
}

/// `mknodat(2)`.
pub fn sys_mknodat<C: Current>(
    rt: &mut C,
    dirfd: i32,
    pathname: usize,
    mode: u32,
    dev: u64,
) -> Result<usize, Errno> {
    let path = resolve_at(rt, dirfd, pathname)?;
    let kind = match mode & S_IFMT {
        0 | S_IFREG => NodeKind::Regular,
        S_IFIFO => NodeKind::Fifo,
        S_IFCHR => NodeKind::CharDevice,
        S_IFBLK => NodeKind::BlockDevice,
        S_IFSOCK => NodeKind::Socket,
        S_IFDIR => NodeKind::Directory,
        _ => return Err(Errno::EINVAL),
    };
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    if vfs.lstat(&path).is_ok() {
        return Err(Errno::EEXIST);
    }
    if matches!(kind, NodeKind::CharDevice | NodeKind::BlockDevice) {
        rt.mac_capable(CAP_MKNOD)?;
    }
    let label = rt.mac_create(&path, kind, &[])?;
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    let umask = rt.fs().lock().umask;
    vfs.mknod(&path, kind, (mode & 0o7777) & !umask, dev)
        .map_err(vfs_to_errno)?;
    rt.label_created(&path, label)?;
    Ok(0)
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
