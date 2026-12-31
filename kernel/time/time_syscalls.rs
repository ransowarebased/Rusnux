use rusnux_linux::uaccess;
use super::KernelSyscallRuntime;
use rusnux_arch::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timeval;

pub(crate) fn sys_adjtimex(_rt: &mut KernelSyscallRuntime, buf: usize) -> Result<usize, Errno> {
    if buf == 0 {
        return Err(Errno::EFAULT);
    }
    uaccess::validate_user_range(buf, 208, true)?;
    Ok(0)
}

pub(crate) fn sys_gettimeofday(
    _rt: &mut KernelSyscallRuntime,
    tv: usize,
    tz: usize,
) -> Result<usize, Errno> {
    if tv != 0 {
        let ns = timer::uptime_ns();
        let sec = (ns / 1_000_000_000).saturating_add(super::wall_clock_epoch());
        uaccess::write_user_val(
            tv,
            Timeval {
                tv_sec: i64::try_from(sec).unwrap_or(i64::MAX),
                tv_usec: i64::try_from((ns % 1_000_000_000) / 1_000).unwrap_or(0),
            },
        )?;
    }
    if tz != 0 {
        uaccess::write_user_val(tz, [0i32; 2])?;
    }
    Ok(0)
}
