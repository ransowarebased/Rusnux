use super::KernelSyscallRuntime;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_sync(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}

pub(super) fn sys_fsync(rt: &mut KernelSyscallRuntime, fd: i32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 || rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref).is_none() {
        return Err(Errno::EBADF);
    }
    Ok(0)
}

pub(super) fn sys_fdatasync(rt: &mut KernelSyscallRuntime, fd: i32) -> Result<usize, Errno> {
    rt.sys_fsync(fd)
}

pub(super) fn sys_syncfs(rt: &mut KernelSyscallRuntime, fd: i32) -> Result<usize, Errno> {
    rt.sys_fsync(fd)
}
