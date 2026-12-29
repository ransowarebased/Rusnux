use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_madvise(
    rt: &mut KernelSyscallRuntime,
    _addr: usize,
    _len: usize,
    _advice: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}
