use super::{uaccess, KernelSyscallRuntime};
use rusnux_arch_aarch64::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_BOOTTIME: i32 = 7;
// `clock_nanosleep` flags.
const TIMER_ABSTIME: i32 = 1;

pub(super) fn sys_clock_gettime(
    rt: &mut KernelSyscallRuntime,
    clockid: i32,
    tp: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if tp == 0 {
        return Err(Errno::EFAULT);
    }
    match clockid {
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_BOOTTIME => {
            let ns = timer::uptime_ns();
            let ts = Timespec {
                tv_sec: (ns / 1_000_000_000) as i64,
                tv_nsec: (ns % 1_000_000_000) as i64,
            };
            uaccess::write_user_val(tp, ts)?;
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub(super) fn sys_clock_getres(
    rt: &mut KernelSyscallRuntime,
    _clockid: i32,
    tp: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if tp == 0 {
        return Ok(0);
    }
    let freq = timer::frequency_hz();
    let res_ns = 1_000_000_000u64.checked_div(freq).unwrap_or(1).max(1) as i64;
    let ts = Timespec {
        tv_sec: 0,
        tv_nsec: res_ns,
    };
    uaccess::write_user_val(tp, ts)?;
    Ok(0)
}

pub(super) fn sys_clock_settime(
    rt: &mut KernelSyscallRuntime,
    clockid: i32,
    tp: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.euid != 0 {
        return Err(Errno::EPERM);
    }
    if clockid != CLOCK_REALTIME {
        return Err(Errno::EINVAL);
    }
    let ts: Timespec = uaccess::read_user_val(tp)?;
    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}

pub(super) fn sys_clock_nanosleep(
    rt: &mut KernelSyscallRuntime,
    clockid: i32,
    flags: i32,
    req: usize,
    rem: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !matches!(
        clockid,
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_BOOTTIME
    ) {
        return Err(Errno::EINVAL);
    }
    let ts: Timespec = uaccess::read_user_val(req)?;
    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    let req_ns = (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64);
    let delay_ns = if (flags & TIMER_ABSTIME) != 0 {
        req_ns.saturating_sub(timer::uptime_ns())
    } else {
        req_ns
    };
    if delay_ns > 0 {
        timer::delay_us(delay_ns / 1_000);
    }
    if rem != 0 && (flags & TIMER_ABSTIME) == 0 {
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
