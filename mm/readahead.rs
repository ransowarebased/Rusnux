use super::KernelSyscallRuntime;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_readahead(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    _offset: isize,
    _count: usize,
) -> Result<usize, Errno> {
    rt.sys_fadvise64(fd, 0, 0, 0)
}
