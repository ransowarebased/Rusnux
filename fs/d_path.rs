use super::{uaccess, KernelSyscallRuntime};
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_getcwd(
    rt: &mut KernelSyscallRuntime,
    buf: usize,
    size: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let fs = rt.fs.lock();
    let n = fs.cwd.len();
    if size <= n {
        return Err(Errno::ERANGE);
    }
    uaccess::copy_to_user(buf, fs.cwd.as_bytes())?;
    uaccess::copy_to_user(buf + n, &[0])?;
    Ok(n + 1)
}
