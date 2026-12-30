use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

// `flock` operations.
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

pub(super) fn sys_flock(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    operation: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 || rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref).is_none() {
        return Err(Errno::EBADF);
    }
    let op = operation & !LOCK_NB;
    if !matches!(op, LOCK_SH | LOCK_EX | LOCK_UN) {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}
