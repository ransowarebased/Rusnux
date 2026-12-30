//! Current working directory syscall (`getcwd(2)`).

shared_operations! {
    use rusnux_uapi::errno::Errno;

    /// Implements `getcwd(2)` given the caller's cwd string and a `copy_to_user` sink.
    pub fn sys_getcwd(
        cwd: &str,
        buf: usize,
        size: usize,
        copy_to_user: impl Fn(usize, &[u8]) -> Result<(), Errno>,
    ) -> Result<usize, Errno> {
        let n = cwd.len();
        if size <= n {
            return Err(Errno::ERANGE);
        }
        copy_to_user(buf, cwd.as_bytes())?;
        copy_to_user(buf + n, &[0])?;
        Ok(n + 1)
    }
}

task_operations! {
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
}
