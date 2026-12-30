//! Task-binding runtime adapters for [`rusnux_fs::statfs`].

use super::namespace::vfs_to_errno;
use super::selinuxfs::{selinuxfs_rel, selinuxfs_statfs};
use super::{uaccess, KernelSyscallRuntime, AT_FDCWD};
use alloc::string::String;
use rusnux_linux_compat::errno::Errno;

pub(crate) fn sys_statfs(
    rt: &mut KernelSyscallRuntime,
    path: usize,
    buf: usize,
) -> Result<usize, Errno> {
    if buf == 0 {
        return Err(Errno::EFAULT);
    }
    let p = rt.resolve_at(AT_FDCWD, path)?;
    if selinuxfs_rel(&p).is_some() {
        uaccess::write_user_val(buf, selinuxfs_statfs())?;
        return Ok(0);
    }
    let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
    let sf = vfs.statfs(&p).map_err(vfs_to_errno)?;
    let out = rusnux_fs::statfs::to_statfs(sf);
    uaccess::write_user_val(buf, out)?;
    Ok(0)
}

pub(crate) fn sys_fstatfs(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    buf: usize,
) -> Result<usize, Errno> {
    if buf == 0 {
        return Err(Errno::EFAULT);
    }
    let file = &rt.fdget(fd)?.file;
    if let Some(out) = file.f_op.super_statfs() {
        uaccess::write_user_val(buf, out)?;
        return Ok(0);
    }
    let path = String::from(file.vfs_path().unwrap_or("/"));
    let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
    let sf = vfs.statfs(&path).map_err(vfs_to_errno)?;
    let out = rusnux_fs::statfs::to_statfs(sf);
    uaccess::write_user_val(buf, out)?;
    Ok(0)
}
