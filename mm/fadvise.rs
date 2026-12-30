use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_fadvise64(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    _offset: isize,
    _len: isize,
    _advice: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 || rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref).is_none() {
        return Err(Errno::EBADF);
    }
    Ok(0)
}
