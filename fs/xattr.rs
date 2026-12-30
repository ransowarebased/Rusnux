//! security.selinux through path, l* and f* syscall variants.

use crate::ext4_file::RO_FS;
use crate::internal::Current;
use crate::namei::resolve_at;
use crate::namespace::vfs_to_errno;
use crate::vfs::{NodeKind, Vfs, VfsError};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rusnux_arch::abi::fcntl::AT_FDCWD;
use rusnux_linux::uaccess;
use rusnux_security::selinux::hooks::{class, MacHooks, Object, SELINUX};
use rusnux_security::selinux::selinuxfs_vfs::selinux_to_errno;
use rusnux_security::selinux::SELINUX_MAX_CONTEXT_LEN;
use rusnux_uapi::errno::Errno;

pub const NAME: &str = "security.selinux";
const CREATE: i32 = 1;
const REPLACE: i32 = 2;

/// The inode behind `path` as the security module sees it, on the mounted
/// filesystems or, with `ext4`, only on the read-only backend.
pub fn security_object(
    vfs: Option<&Vfs>,
    path: &str,
    follow: bool,
    ext4: bool,
) -> Result<Object, Errno> {
    if let Some(vfs) = vfs.filter(|_| !ext4) {
        match vfs.security_inode(path, follow) {
            Ok((fs, st, rel)) => {
                return Ok(Object {
                    kind: st.kind,
                    label: fs.security_label(st.ino).map_err(vfs_to_errno)?,
                    readonly: false,
                    fstype: fs.fs_type(),
                    path: alloc::format!("/{rel}"),
                })
            }
            Err(VfsError::NotFound) => (),
            Err(err) => return Err(vfs_to_errno(err)),
        }
    }
    let mut ro_fs = RO_FS.lock();
    let backend = ro_fs.as_mut().ok_or(Errno::ENOENT)?;
    Ok(Object {
        kind: NodeKind::Regular,
        label: backend.security_label(path, follow)?,
        readonly: true,
        fstype: "ext4",
        path: String::from(path),
    })
}

/// Stores the label of a new inode, removing the inode if that fails.
pub fn label_created(vfs: Option<&Vfs>, path: &str, label: Option<Vec<u8>>) -> Result<(), Errno> {
    let Some(label) = label else { return Ok(()) };
    let vfs = vfs.ok_or(Errno::ENOENT)?;
    let (fs, st, _) = vfs.security_inode(path, false).map_err(vfs_to_errno)?;
    match fs.set_security_label(st.ino, label) {
        Ok(()) | Err(VfsError::NotSupported) => Ok(()),
        Err(err) => {
            let _ = if st.kind == NodeKind::Directory {
                vfs.rmdir(path)
            } else {
                vfs.unlink(path)
            };
            Err(vfs_to_errno(err))
        }
    }
}

pub fn output(ptr: usize, size: usize, data: &[u8]) -> Result<usize, Errno> {
    if size > 0 && !data.is_empty() {
        if size < data.len() {
            return Err(Errno::ERANGE);
        }
        uaccess::copy_to_user(ptr, data)?;
    }
    Ok(data.len())
}

pub fn validate_set(flags: i32, size: usize, exists: bool) -> Result<(), Errno> {
    if !matches!(flags, 0 | CREATE | REPLACE) || !(1..=SELINUX_MAX_CONTEXT_LEN).contains(&size) {
        return Err(Errno::EINVAL);
    }
    if flags == CREATE && exists {
        return Err(Errno::EEXIST);
    }
    if flags == REPLACE && !exists {
        return Err(Errno::ENODATA);
    }
    Ok(())
}

enum Target {
    Path(usize, bool),
    Fd(i32),
}
enum Operation {
    Read(usize, usize),
    List(usize, usize),
    Set(usize, usize, i32),
    Remove,
}

fn xattr<C: Current>(
    rt: &mut C,
    target: Target,
    name: usize,
    op: Operation,
) -> Result<usize, Errno> {
    let (path, follow, ext4) = match target {
        Target::Path(ptr, follow) => (resolve_at(rt, AT_FDCWD, ptr)?, follow, false),
        Target::Fd(fd) => match &rt.fdget(fd)?.file.f_path {
            Some(path) => (path.name.clone(), true, path.ext4),
            None => return Err(Errno::EOPNOTSUPP),
        },
    };
    rt.mac_walk(&path)?;
    let obj = rt.security_object(&path, follow, ext4)?;
    if !matches!(op, Operation::List(..)) && uaccess::copy_cstr_from_user(name, 255)? != NAME {
        return Err(if matches!(op, Operation::Set(..)) {
            Errno::EOPNOTSUPP
        } else {
            Errno::ENODATA
        });
    }
    let old = rt.inode_sid(&obj);
    let class = class(obj.kind);
    match op {
        Operation::Read(ptr, size) => {
            rt.mac_allow(old, class, &["getattr"])?;
            // With a policy every inode has a context, stored or derived.
            let context = if rt.mac_active() && old != 0 {
                SELINUX
                    .lock()
                    .sid_to_context(old)
                    .map_err(selinux_to_errno)?
            } else {
                obj.label.clone().ok_or(Errno::ENODATA)?
            };
            output(ptr, size, &context)
        }
        Operation::List(ptr, size) => {
            rt.mac_allow(old, class, &["getattr"])?;
            let labeled = obj.label.is_some() || rt.mac_active();
            output(ptr, size, if labeled { b"security.selinux\0" } else { b"" })
        }
        // Removing a mandatory label is not a relabel operation.
        Operation::Remove => Err(if obj.readonly {
            Errno::EROFS
        } else if obj.label.is_none() {
            Errno::ENODATA
        } else {
            Errno::EACCES
        }),
        Operation::Set(ptr, size, flags) => {
            if obj.readonly {
                return Err(Errno::EROFS);
            }
            validate_set(flags, size, obj.label.is_some())?;
            let vfs = rt.vfs().ok_or(Errno::ENOENT)?;
            let owner = vfs
                .security_inode(&path, follow)
                .map_err(vfs_to_errno)?
                .1
                .uid;
            if rt.euid() != 0 && rt.euid() != owner {
                return Err(Errno::EPERM);
            }
            let mut data = vec![0; size];
            uaccess::copy_from_user(ptr, &mut data)?;
            if SELINUX.lock().policy_info().is_some() {
                let new = SELINUX
                    .lock()
                    .context_to_sid(&data)
                    .map_err(selinux_to_errno)?;
                let current = rt.current_security().sid;
                rt.avc_check(current, old, class, &["relabelfrom"], Some(&path))?;
                rt.avc_check(current, new, class, &["relabelto"], Some(&path))?;
                let mut selinux = SELINUX.lock();
                if let Some(id) = selinux.class_id(class) {
                    selinux
                        .validate_transition(old, new, current, id)
                        .map_err(selinux_to_errno)?;
                }
            } else {
                if rt.euid() != 0 {
                    return Err(Errno::EACCES);
                }
                let label = data.strip_suffix(&[0]).unwrap_or(&data);
                if label.is_empty() || label.contains(&0) || core::str::from_utf8(label).is_err() {
                    return Err(Errno::EINVAL);
                }
            }
            let vfs = rt.vfs().ok_or(Errno::ENOENT)?;
            let (fs, st, _) = vfs.security_inode(&path, follow).map_err(vfs_to_errno)?;
            fs.set_security_label(st.ino, data).map_err(|e| {
                if e == crate::vfs::VfsError::NotSupported {
                    Errno::EOPNOTSUPP
                } else {
                    vfs_to_errno(e)
                }
            })?;
            Ok(0)
        }
    }
}

/// `setxattr(2)` and `lsetxattr(2)`.
pub fn sys_setxattr<C: Current>(
    rt: &mut C,
    path: usize,
    name: usize,
    value: usize,
    size: usize,
    flags: i32,
    follow: bool,
) -> Result<usize, Errno> {
    xattr(
        rt,
        Target::Path(path, follow),
        name,
        Operation::Set(value, size, flags),
    )
}
/// `fsetxattr(2)`.
pub fn sys_fsetxattr<C: Current>(
    rt: &mut C,
    fd: i32,
    name: usize,
    value: usize,
    size: usize,
    flags: i32,
) -> Result<usize, Errno> {
    xattr(rt, Target::Fd(fd), name, Operation::Set(value, size, flags))
}
/// `getxattr(2)` and `lgetxattr(2)`.
pub fn sys_getxattr<C: Current>(
    rt: &mut C,
    path: usize,
    name: usize,
    value: usize,
    size: usize,
    follow: bool,
) -> Result<usize, Errno> {
    xattr(
        rt,
        Target::Path(path, follow),
        name,
        Operation::Read(value, size),
    )
}
/// `fgetxattr(2)`.
pub fn sys_fgetxattr<C: Current>(
    rt: &mut C,
    fd: i32,
    name: usize,
    value: usize,
    size: usize,
) -> Result<usize, Errno> {
    xattr(rt, Target::Fd(fd), name, Operation::Read(value, size))
}
/// `listxattr(2)` and `llistxattr(2)`.
pub fn sys_listxattr<C: Current>(
    rt: &mut C,
    path: usize,
    list: usize,
    size: usize,
    follow: bool,
) -> Result<usize, Errno> {
    xattr(
        rt,
        Target::Path(path, follow),
        0,
        Operation::List(list, size),
    )
}
/// `flistxattr(2)`.
pub fn sys_flistxattr<C: Current>(
    rt: &mut C,
    fd: i32,
    list: usize,
    size: usize,
) -> Result<usize, Errno> {
    xattr(rt, Target::Fd(fd), 0, Operation::List(list, size))
}
/// `removexattr(2)` and `lremovexattr(2)`.
pub fn sys_removexattr<C: Current>(
    rt: &mut C,
    path: usize,
    name: usize,
    follow: bool,
) -> Result<usize, Errno> {
    xattr(rt, Target::Path(path, follow), name, Operation::Remove)
}
/// `fremovexattr(2)`.
pub fn sys_fremovexattr<C: Current>(rt: &mut C, fd: i32, name: usize) -> Result<usize, Errno> {
    xattr(rt, Target::Fd(fd), name, Operation::Remove)
}
