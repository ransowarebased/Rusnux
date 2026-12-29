use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_syslog(
    rt: &mut KernelSyscallRuntime,
    ty: i32,
    _bufp: usize,
    _len: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if ty == 10 {
        return Ok(16 * 1024);
    }
    Ok(0)
}
