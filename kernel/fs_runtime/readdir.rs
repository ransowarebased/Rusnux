//! Task-binding runtime adapters for [`rusnux_fs::readdir`].

use super::{uaccess, KernelSyscallRuntime};

use rusnux_linux_compat::errno::Errno;

pub(crate) fn sys_getdents64(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    dirp: usize,
    count: usize,
) -> Result<usize, Errno> {
    rt.mac_fd(fd, &["read"])?;
    rt.with_file(fd, |rt, file| {
        let dir = file.f_op.iterate_shared(file, rt)?;
        let (total, position) =
            rusnux_fs::readdir::getdents64(&dir, file.pos(), count, |off, record| {
                uaccess::copy_to_user(dirp.checked_add(off).ok_or(Errno::EFAULT)?, record)
            })?;
        file.set_pos(position);
        Ok(total)
    })
}
