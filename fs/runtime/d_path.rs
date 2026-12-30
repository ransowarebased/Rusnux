//! Task-binding runtime adapters for [`rusnux_fs::d_path`].

use crate::{uaccess, KernelSyscallRuntime};
use rusnux_linux_compat::errno::Errno;

pub(crate) fn sys_getcwd(
    rt: &mut KernelSyscallRuntime,
    buf: usize,
    size: usize,
) -> Result<usize, Errno> {
    let cwd = rt.fs.lock().cwd.clone();
    rusnux_fs::d_path::sys_getcwd(&cwd, buf, size, uaccess::copy_to_user)
}
