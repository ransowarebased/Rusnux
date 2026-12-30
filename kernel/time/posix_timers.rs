use rusnux_security::selinux::hooks::MacHooks;
use rusnux_linux::uaccess;
use super::hrtimer::{hrtimer_nanosleep, read_duration};
use super::KernelSyscallRuntime;
use rusnux_arch::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_BOOTTIME: i32 = 7;
// `clock_nanosleep` flags.
const TIMER_ABSTIME: i32 = 1;

pub(crate) fn sys_clock_gettime(
    _rt: &mut KernelSyscallRuntime,
    clockid: i32,
    tp: usize,
) -> Result<usize, Errno> {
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

pub(crate) fn sys_clock_getres(
    _rt: &mut KernelSyscallRuntime,
    _clockid: i32,
    tp: usize,
) -> Result<usize, Errno> {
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

pub(crate) fn sys_clock_settime(
    rt: &mut KernelSyscallRuntime,
    clockid: i32,
    tp: usize,
) -> Result<usize, Errno> {
    if rt.cred.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(super::CAP_SYS_TIME)?;
    if clockid != CLOCK_REALTIME {
        return Err(Errno::EINVAL);
    }
    let ts: Timespec = uaccess::read_user_val(tp)?;
    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}

pub(crate) fn sys_clock_nanosleep(
    rt: &mut KernelSyscallRuntime,
    clockid: i32,
    flags: i32,
    req: usize,
    rem: usize,
) -> Result<usize, Errno> {
    if !matches!(
        clockid,
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_BOOTTIME
    ) {
        return Err(Errno::EINVAL);
    }
    let time = read_duration(req)?;
    if flags & TIMER_ABSTIME != 0 {
        // The caller knows when an absolute sleep ends.
        return hrtimer_nanosleep(rt, time, 0);
    }
    hrtimer_nanosleep(rt, timer::uptime_ns().saturating_add(time), rem)
}
