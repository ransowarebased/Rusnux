//! Generic `ioctl(2)` dispatch, as in Linux `fs/ioctl.c`.
//!
//! Handles descriptor/file generic commands (`FIOCLEX`, `FIONCLEX`, `FIONBIO`,
//! `FIONREAD`), checks the LSM hook, and forwards everything else to the open
//! file's `unlocked_ioctl`.
use rusnux_linux::fdtable::FdTable;
use rusnux_security::selinux::hooks::{MacHooks, MacHost};
use rusnux_linux::uaccess;
use rusnux_arch::abi::fcntl::O_NONBLOCK;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::ioctls::*;

pub fn sys_ioctl<C: FdTable + MacHost>(
    rt: &mut C,
    fd: i32,
    cmd: u32,
    arg: usize,
) -> Result<usize, Errno> {
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    let _ = rt.fdget(fd)?;
    if matches!(cmd, FIOCLEX | FIONCLEX) {
        rt.set_cloexec(fd, cmd == FIOCLEX)?;
        return Ok(0);
    }
    // Descriptor flags are not an operation on the file itself.
    rt.mac_fd(fd, &["ioctl"])?;
    match cmd {
        FIONBIO => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let on: i32 = uaccess::read_user_val(arg)?;
            let nonblock = on != 0;
            rt.with_file(fd, |rt, file| {
                let mut flags = file.flags();
                if nonblock {
                    flags |= O_NONBLOCK;
                } else {
                    flags &= !O_NONBLOCK;
                }
                file.set_flags(flags);
                file.f_op.fionbio(file, rt, nonblock);
                Ok(0)
            })
        }
        FIONREAD => {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let avail = rt.with_file(fd, |rt, file| file.f_op.bytes_available(file, rt))?;
            let avail_i32 = i32::try_from(avail).map_err(|_| Errno::EOVERFLOW)?;
            uaccess::write_user_val(arg, avail_i32)?;
            Ok(0)
        }
        _ => rt.with_file(fd, |rt, file| file.f_op.unlocked_ioctl(file, rt, cmd, arg)),
    }
}
