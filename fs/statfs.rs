use super::file::{FdEntry, FdKind};
use super::namespace::vfs_to_errno;
use super::selinuxfs::{selinuxfs_rel, SELINUXFS_MAGIC};
use super::{uaccess, KernelSyscallRuntime, AT_FDCWD};
use alloc::string::String;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::StatFs;

pub(super) fn sys_statfs(
    rt: &mut KernelSyscallRuntime,
    path: usize,
    buf: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if buf == 0 {
        return Err(Errno::EFAULT);
    }
    let p = rt.resolve_at(AT_FDCWD, path)?;
    if selinuxfs_rel(&p).is_some() {
        return write_selinuxfs(buf);
    }
    let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
    let sf = vfs.statfs(&p).map_err(vfs_to_errno)?;
    let out = StatFs {
        f_type: sf.fs_type,
        f_bsize: sf.block_size,
        f_blocks: sf.blocks,
        f_bfree: sf.bfree,
        f_bavail: sf.bavail,
        f_files: sf.files,
        f_ffree: sf.ffree,
        f_fsid: [0, 0],
        f_namelen: sf.namelen,
        f_frsize: sf.block_size,
        f_flags: sf.flags,
        f_spare: [0; 4],
    };
    uaccess::write_user_val(buf, out)?;
    Ok(0)
}

pub(super) fn sys_fstatfs(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    buf: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if buf == 0 {
        return Err(Errno::EFAULT);
    }
    let path = match rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
        Some(FdEntry {
            kind: FdKind::SelinuxNode { .. },
            ..
        }) => return write_selinuxfs(buf),
        Some(FdEntry {
            kind: FdKind::VfsFile { path, .. },
            ..
        }) => path.clone(),
        Some(_) => String::from("/"),
        None => return Err(Errno::EBADF),
    };
    let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
    let sf = vfs.statfs(&path).map_err(vfs_to_errno)?;
    let out = StatFs {
        f_type: sf.fs_type,
        f_bsize: sf.block_size,
        f_blocks: sf.blocks,
        f_bfree: sf.bfree,
        f_bavail: sf.bavail,
        f_files: sf.files,
        f_ffree: sf.ffree,
        f_fsid: [0, 0],
        f_namelen: sf.namelen,
        f_frsize: sf.block_size,
        f_flags: sf.flags,
        f_spare: [0; 4],
    };
    uaccess::write_user_val(buf, out)?;
    Ok(0)
}

fn write_selinuxfs(buf: usize) -> Result<usize, Errno> {
    let out = StatFs {
        f_type: SELINUXFS_MAGIC,
        f_bsize: 4096,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_fsid: [0, 0],
        f_namelen: 255,
        f_frsize: 4096,
        f_flags: 0,
        f_spare: [0; 4],
    };
    uaccess::write_user_val(buf, out)?;
    Ok(0)
}
