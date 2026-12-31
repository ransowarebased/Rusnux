use rusnux_linux::fdtable::FdTable;
use rusnux_security::selinux::hooks::MacHost;
use rusnux_linux::uaccess;
use core::mem::size_of;
use rusnux_uapi::errno::Errno;
use rusnux_arch::abi::fcntl::*;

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
pub struct Flock {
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

pub fn sys_fcntl<C: FdTable + MacHost>(
    rt: &mut C,
    fd: i32,
    cmd: i32,
    arg: usize,
) -> Result<usize, Errno> {
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    match cmd {
        F_DUPFD | F_DUPFD_CLOEXEC => {
            let file = rt.fdget(fd)?.file;
            let fd_flags = if cmd == F_DUPFD_CLOEXEC {
                FD_CLOEXEC
            } else {
                0
            };
            rt.fd_install_from(arg, file, fd_flags)
                .and_then(|fd| usize::try_from(fd).map_err(|_| Errno::EBADF))
        }
        F_GETFD => Ok(rt.fdget(fd)?.fd_flags.cast_unsigned() as usize),
        F_SETFD => {
            rt.set_cloexec(fd, arg & (FD_CLOEXEC.cast_unsigned() as usize) != 0)?;
            Ok(0)
        }
        F_GETFL => Ok(rt.fdget(fd)?.file.flags().cast_unsigned() as usize),
        F_SETFL => {
            let mut flags = 0;
            if arg & (O_NONBLOCK.cast_unsigned() as usize) != 0 {
                flags |= O_NONBLOCK;
            }
            if arg & (O_APPEND.cast_unsigned() as usize) != 0 {
                flags |= O_APPEND;
            }
            rt.fdget(fd)?.file.set_flags(flags);
            Ok(0)
        }
        F_GETLK | F_OFD_GETLK => {
            if rt.fdget(fd).is_err() {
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
            if rt.fdget(fd).is_err() {
                return Err(Errno::EBADF);
            }
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let _fl: Flock = uaccess::read_user_val(arg)?;
            Ok(0)
        }
        F_GETOWN => {
            if rt.fdget(fd).is_err() {
                return Err(Errno::EBADF);
            }
            Ok(rt.current_pid() as usize)
        }
        F_SETOWN => {
            if rt.fdget(fd).is_err() {
                return Err(Errno::EBADF);
            }
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}
