use rusnux_linux::uaccess;
use super::{signal, task, KernelSyscallRuntime};
use rusnux_arch::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

pub(crate) fn sys_nanosleep(
    rt: &mut KernelSyscallRuntime,
    req: usize,
    rem: usize,
) -> Result<usize, Errno> {
    let duration = read_duration(req)?;
    hrtimer_nanosleep(rt, timer::uptime_ns().saturating_add(duration), rem)
}

/// Reads a `struct timespec` as nanoseconds.
pub(crate) fn read_duration(ptr: usize) -> Result<u64, Errno> {
    let ts: Timespec = uaccess::read_user_val(ptr)?;
    let sec = u64::try_from(ts.tv_sec).map_err(|_| Errno::EINVAL)?;
    let nsec = u64::try_from(ts.tv_nsec).map_err(|_| Errno::EINVAL)?;
    if nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    Ok(sec.saturating_mul(1_000_000_000).saturating_add(nsec))
}

/// Sleeps until `deadline_ns`. A signal ends the sleep early and stores the
/// time left at `rmtp`, unless that is null.
pub(super) fn hrtimer_nanosleep(
    rt: &mut KernelSyscallRuntime,
    deadline_ns: u64,
    rmtp: usize,
) -> Result<usize, Errno> {
    if rt.may_block {
        task::request_block(task::WaitRequest {
            reason: task::WaitReason::Sleep { rmtp },
            deadline_ns: Some(deadline_ns),
        });
        return Ok(0);
    }
    loop {
        let left = deadline_ns.saturating_sub(timer::uptime_ns());
        if left == 0 {
            return Ok(0);
        }
        if signal::has_unmasked_pending(rt) {
            write_time_left(deadline_ns, rmtp)?;
            return Err(Errno::EINTR);
        }
        timer::delay_us((left / 1_000).clamp(1, 10_000));
    }
}

/// Stores the time left until `deadline_ns` at `rmtp`, unless that is null.
pub(crate) fn write_time_left(deadline_ns: u64, rmtp: usize) -> Result<(), Errno> {
    if rmtp == 0 {
        return Ok(());
    }
    let left = deadline_ns.saturating_sub(timer::uptime_ns());
    uaccess::write_user_val(
        rmtp,
        Timespec {
            tv_sec: i64::try_from(left / 1_000_000_000).unwrap_or(i64::MAX),
            tv_nsec: i64::try_from(left % 1_000_000_000).unwrap_or(0),
        },
    )
}
