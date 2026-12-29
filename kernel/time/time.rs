use super::{uaccess, KernelSyscallRuntime};
use rusnux_arch_aarch64::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timeval;

pub(super) fn sys_adjtimex(rt: &mut KernelSyscallRuntime, buf: usize) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if buf == 0 {
        return Err(Errno::EFAULT);
    }
    uaccess::validate_user_range(buf, 208, true)?;
    Ok(0)
}

pub(super) fn sys_gettimeofday(
    rt: &mut KernelSyscallRuntime,
    tv: usize,
    tz: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if tv != 0 {
        let ns = timer::uptime_ns();
        uaccess::write_user_val(
            tv,
            Timeval {
                tv_sec: (ns / 1_000_000_000) as i64,
                tv_usec: ((ns % 1_000_000_000) / 1_000) as i64,
            },
        )?;
    }
    if tz != 0 {
        uaccess::write_user_val(tz, [0i32; 2])?;
    }
    Ok(0)
}
