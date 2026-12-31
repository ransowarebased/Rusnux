use rusnux_security::selinux::hooks::MacHooks;
use rusnux_linux::uaccess;
use super::hrtimer::{hrtimer_nanosleep, read_duration};
use super::KernelSyscallRuntime;
use core::sync::atomic::{AtomicU64, Ordering};
use rusnux_arch::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;
const CLOCK_REALTIME_COARSE: i32 = 5;
const CLOCK_MONOTONIC_COARSE: i32 = 6;
const CLOCK_BOOTTIME: i32 = 7;
// `clock_nanosleep` flags.
const TIMER_ABSTIME: i32 = 1;

static WALL_EPOCH_SEC: AtomicU64 = AtomicU64::new(0);

/// Sets the boot wall-clock epoch offset in seconds added to realtime clocks.
pub fn set_wall_clock_epoch(epoch_sec: u64) {
    WALL_EPOCH_SEC.store(epoch_sec, Ordering::Relaxed);
}

/// Returns the boot wall-clock epoch offset in seconds.
pub fn wall_clock_epoch() -> u64 {
    WALL_EPOCH_SEC.load(Ordering::Relaxed)
}

pub(crate) fn sys_clock_gettime(
    _rt: &mut KernelSyscallRuntime,
    clockid: i32,
    tp: usize,
) -> Result<usize, Errno> {
    if tp == 0 {
        return Err(Errno::EFAULT);
    }
    match clockid {
        CLOCK_REALTIME
        | CLOCK_REALTIME_COARSE
        | CLOCK_MONOTONIC
        | CLOCK_MONOTONIC_RAW
        | CLOCK_MONOTONIC_COARSE
        | CLOCK_BOOTTIME => {
            let ns = timer::uptime_ns();
            let mut sec = ns / 1_000_000_000;
            if matches!(clockid, CLOCK_REALTIME | CLOCK_REALTIME_COARSE) {
                sec = sec.saturating_add(wall_clock_epoch());
            }
            let ts = Timespec {
                tv_sec: i64::try_from(sec).unwrap_or(i64::MAX),
                tv_nsec: i64::try_from(ns % 1_000_000_000).unwrap_or(0),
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
    let res_ns =
        i64::try_from(1_000_000_000u64.checked_div(freq).unwrap_or(1).max(1)).unwrap_or(i64::MAX);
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
    let sec = u64::try_from(ts.tv_sec).map_err(|_| Errno::EINVAL)?;
    if ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    let uptime_sec = timer::uptime_ns() / 1_000_000_000;
    set_wall_clock_epoch(sec.saturating_sub(uptime_sec));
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
