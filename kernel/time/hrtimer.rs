use super::{signal, task, uaccess, KernelSyscallRuntime};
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
    let dur_ns = (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64);
    if dur_ns > 0 {
        let now = timer::uptime_ns();
        let deadline_ns = now.saturating_add(dur_ns);
        if signal::has_unmasked_pending(rt) {
            if rem != 0 {
                uaccess::write_user_val(rem, ts)?;
            }
            return Err(Errno::EINTR);
        }
        if rt.unwind_on_exit
            && (crate::task::SCHEDULER.lock().has_runnable_other(rt.tid) || task::has_other_runnable_task(rt.tid))
        {
            task::request_block(task::WaitRequest {
                reason: task::WaitReason::Sleep,
                deadline_ns: Some(deadline_ns),
            });
        } else {
            // Bounded chunked wait so unmasked signals can interrupt single-task sleep.
            loop {
                let cur = timer::uptime_ns();
                if cur >= deadline_ns {
                    break;
                }
                if signal::has_unmasked_pending(rt) {
                    if rem != 0 {
                        let left = deadline_ns.saturating_sub(cur);
                        uaccess::write_user_val(
                            rem,
                            Timespec {
                                tv_sec: (left / 1_000_000_000) as i64,
                                tv_nsec: (left % 1_000_000_000) as i64,
                            },
                        )?;
                    }
                    return Err(Errno::EINTR);
                }
                let step_us = (deadline_ns.saturating_sub(cur) / 1_000).clamp(1, 10_000);
                timer::delay_us(step_us);
            }
        }
    }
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
