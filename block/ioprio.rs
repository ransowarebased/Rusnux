use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_ioprio_set(
    rt: &mut KernelSyscallRuntime,
    _which: i32,
    _who: i32,
    _ioprio: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}

pub(super) fn sys_ioprio_get(
    rt: &mut KernelSyscallRuntime,
    _which: i32,
    _who: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}
