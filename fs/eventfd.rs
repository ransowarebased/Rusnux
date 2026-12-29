use super::file::FdKind;
use super::{KernelSyscallRuntime, FD_CLOEXEC, O_CLOEXEC, O_NONBLOCK};
use rusnux_linux_compat::errno::Errno;

// `eventfd2` flags.
const EFD_SEMAPHORE: i32 = 1;
const EFD_CLOEXEC: i32 = O_CLOEXEC;
const EFD_NONBLOCK: i32 = O_NONBLOCK;

pub(super) fn sys_eventfd2(
    rt: &mut KernelSyscallRuntime,
    initval: u32,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if (flags & !(EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE)) != 0 {
        return Err(Errno::EINVAL);
    }
    let fd_flags = if (flags & EFD_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let status_flags = flags & EFD_NONBLOCK;
    let semaphore = (flags & EFD_SEMAPHORE) != 0;
    let id = rt.posix.create_eventfd(initval, semaphore)?;
    match rt.alloc_fd_from(0, FdKind::EventFd { id }, fd_flags, status_flags) {
        Ok(fd) => Ok(fd as usize),
        Err(e) => {
            rt.posix.close_eventfd(id);
            Err(e)
        }
    }
}
