use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_mlock(
    _rt: &mut KernelSyscallRuntime,
    _addr: usize,
    _len: usize,
) -> Result<usize, Errno> {
    Ok(0)
}

pub(super) fn sys_munlock(
    _rt: &mut KernelSyscallRuntime,
    _addr: usize,
    _len: usize,
) -> Result<usize, Errno> {
    Ok(0)
}

pub(super) fn sys_mlockall(_rt: &mut KernelSyscallRuntime, _flags: i32) -> Result<usize, Errno> {
    Ok(0)
}

pub(super) fn sys_munlockall(_rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    Ok(0)
}
