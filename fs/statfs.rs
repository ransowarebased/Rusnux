shared_operations! {
    use rusnux_uapi::types::StatFs;

    pub fn to_statfs(sf: crate::vfs::VfsStatFs) -> StatFs {
        StatFs {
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
        }
    }
}

task_operations! {
    use super::namespace::vfs_to_errno;
    use super::selinuxfs::{selinuxfs_rel, selinuxfs_statfs};
    use super::{uaccess, KernelSyscallRuntime, AT_FDCWD};
    use alloc::string::String;
    use rusnux_linux_compat::errno::Errno;

    pub(super) fn sys_statfs(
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

    pub(super) fn sys_fstatfs(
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
}
