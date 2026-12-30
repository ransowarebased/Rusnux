use super::{
    uaccess, KernelSyscallRuntime, FD_CLOEXEC, F_DUPFD_CLOEXEC, F_GETFD, F_GETFL, F_SETFD, F_SETFL,
    O_APPEND, O_NONBLOCK,
};
use core::mem::size_of;
use rusnux_linux_compat::errno::Errno;

// `fcntl` commands.
const F_DUPFD: i32 = 0;
const F_GETLK: i32 = 5;
const F_SETLK: i32 = 6;
const F_SETLKW: i32 = 7;
const F_SETOWN: i32 = 8;
const F_GETOWN: i32 = 9;
const F_OFD_GETLK: i32 = 36;
const F_OFD_SETLK: i32 = 37;
const F_OFD_SETLKW: i32 = 38;
const F_UNLCK: i16 = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Flock {
    l_type: i16,
    l_whence: i16,
    _pad: i32,
    l_start: i64,
    l_len: i64,
    l_pid: i32,
    _pad2: i32,
}

const _: () = {
    assert!(size_of::<Flock>() == 32);
};

pub(super) fn sys_fcntl(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    cmd: i32,
    arg: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let (old_kind, status_flags) = {
                let files = rt.files.lock();
                let Some(Some(old_entry)) = files.fds.get(fd as usize) else {
                    return Err(Errno::EBADF);
                };
                (old_entry.kind.clone(), old_entry.status_flags)
            };
            let fd_flags = if cmd == F_DUPFD_CLOEXEC {
                FD_CLOEXEC
            } else {
                0
            };
            let new_kind = rt.clone_fd_ref(&old_kind);
            match rt.alloc_fd_from(arg, new_kind.clone(), fd_flags, status_flags) {
                Ok(newfd) => Ok(newfd as usize),
                Err(e) => {
                    rt.drop_fd_kind(new_kind);
                    Err(e)
                }
            }
        }
        F_GETFD => {
            let files = rt.files.lock();
            let Some(Some(entry)) = files.fds.get(fd as usize) else {
                return Err(Errno::EBADF);
            };
            Ok(entry.fd_flags as usize)
        }
        F_SETFD => {
            let mut files = rt.files.lock();
            let Some(Some(entry)) = files.fds.get_mut(fd as usize) else {
                return Err(Errno::EBADF);
            };
            entry.fd_flags = (arg as i32) & FD_CLOEXEC;
            Ok(0)
        }
        F_GETFL => {
            let files = rt.files.lock();
            let Some(Some(entry)) = files.fds.get(fd as usize) else {
                return Err(Errno::EBADF);
            };
            Ok(entry.status_flags as usize)
        }
        F_SETFL => {
            let mut files = rt.files.lock();
            let Some(Some(entry)) = files.fds.get_mut(fd as usize) else {
                return Err(Errno::EBADF);
            };
            entry.status_flags = (arg as i32) & (O_NONBLOCK | O_APPEND);
            Ok(0)
        }
        F_GETLK | F_OFD_GETLK => {
            if rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref).is_none() {
                return Err(Errno::EBADF);
            }
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let mut fl: Flock = uaccess::read_user_val(arg)?;
            fl.l_type = F_UNLCK;
            uaccess::write_user_val(arg, fl)?;
            Ok(0)
        }
        F_SETLK | F_SETLKW | F_OFD_SETLK | F_OFD_SETLKW => {
            if rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref).is_none() {
                return Err(Errno::EBADF);
            }
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let _fl: Flock = uaccess::read_user_val(arg)?;
            Ok(0)
        }
        F_GETOWN => {
            if rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref).is_none() {
                return Err(Errno::EBADF);
            }
            Ok(rt.pid as usize)
        }
        F_SETOWN => {
            if rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref).is_none() {
                return Err(Errno::EBADF);
            }
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}
