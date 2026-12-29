use super::{uaccess, KernelSyscallRuntime};
use rusnux_arch_aarch64::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

pub(super) fn sys_nanosleep(
    rt: &mut KernelSyscallRuntime,
    req: usize,
    rem: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let ts: Timespec = uaccess::read_user_val(req)?;
    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    let total_us = (ts.tv_sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add((ts.tv_nsec as u64) / 1_000);
    timer::delay_us(total_us);
    if rem != 0 {
        uaccess::write_user_val(
            rem,
            Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        )?;
    }
    Ok(0)
}
