use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_madvise(
    _rt: &mut KernelSyscallRuntime,
    _addr: usize,
    _len: usize,
    _advice: i32,
) -> Result<usize, Errno> {
    Ok(0)
}
