use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_mlock(
    rt: &mut KernelSyscallRuntime,
    _addr: usize,
    _len: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}

pub(super) fn sys_munlock(
    rt: &mut KernelSyscallRuntime,
    _addr: usize,
    _len: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}

pub(super) fn sys_mlockall(rt: &mut KernelSyscallRuntime, _flags: i32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}

pub(super) fn sys_munlockall(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}
