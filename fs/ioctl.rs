//! Generic `ioctl(2)` dispatch, as in Linux `fs/ioctl.c`.
//!
//! Handles descriptor/file generic commands (`FIOCLEX`, `FIONCLEX`, `FIONBIO`,
//! `FIONREAD`), checks the LSM hook, and forwards everything else to the open
//! file's `unlocked_ioctl`.
use super::{uaccess, KernelSyscallRuntime, FD_CLOEXEC, FIOCLEX, FIONBIO, FIONCLEX, FIONREAD, O_NONBLOCK};
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_ioctl(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    cmd: u32,
    arg: usize,
) -> Result<usize, Errno> {
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    let _ = rt.fdget(fd)?;
    match cmd {
        FIOCLEX => {
            if let Some(Some(entry)) = rt.files.lock().fds.get_mut(fd as usize) {
                entry.fd_flags |= FD_CLOEXEC;
            }
            return Ok(0);
        }
        FIONCLEX => {
            if let Some(Some(entry)) = rt.files.lock().fds.get_mut(fd as usize) {
                entry.fd_flags &= !FD_CLOEXEC;
            }
            return Ok(0);
        }
        _ => {}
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
            uaccess::write_user_val(arg, avail as i32)?;
            Ok(0)
        }
        _ => rt.with_file(fd, |rt, file| file.f_op.unlocked_ioctl(file, rt, cmd, arg)),
    }
}
