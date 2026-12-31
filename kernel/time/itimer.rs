use rusnux_linux::uaccess;
use super::KernelSyscallRuntime;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch::IrqSafeSpinLock;
use rusnux_arch::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timeval;

const ITIMER_REAL: usize = 0;
const SIGALRM: u32 = 14;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ItimerVal {
    pub(crate) it_interval: Timeval,
    pub(crate) it_value: Timeval,
}

const _: () = {
    assert!(size_of::<ItimerVal>() == 32);
};

static ITIMER_DEADLINES: IrqSafeSpinLock<Vec<(u64, [Option<u64>; 3])>> =
    IrqSafeSpinLock::new(Vec::new());

fn timeval_to_ns(tv: Timeval) -> u64 {
    if tv.tv_sec <= 0 && tv.tv_usec <= 0 {
        return 0;
    }
    let sec = u64::try_from(tv.tv_sec).unwrap_or(0);
    let usec = u64::try_from(tv.tv_usec).unwrap_or(0);
    sec.saturating_mul(1_000_000_000)
        .saturating_add(usec.saturating_mul(1_000))
}

fn ns_to_timeval(ns: u64) -> Timeval {
    Timeval {
        tv_sec: i64::try_from(ns / 1_000_000_000).unwrap_or(i64::MAX),
        tv_usec: i64::try_from((ns % 1_000_000_000) / 1_000).unwrap_or(0),
    }
}

fn set_deadline(pid: u64, which: usize, deadline: Option<u64>) {
    let mut table = ITIMER_DEADLINES.lock();
    if let Some((_, slots)) = table.iter_mut().find(|(p, _)| *p == pid) {
        slots[which] = deadline;
    } else if deadline.is_some() {
        let mut slots = [None; 3];
        slots[which] = deadline;
        table.push((pid, slots));
    }
}

fn get_deadline(pid: u64, which: usize) -> Option<u64> {
    let table = ITIMER_DEADLINES.lock();
    table
        .iter()
        .find(|(p, _)| *p == pid)
        .and_then(|(_, slots)| slots[which])
}

/// Removes any armed interval-timer deadlines associated with exiting `pid`.
pub(crate) fn clear_itimers_on_exit(pid: u64) {
    ITIMER_DEADLINES.lock().retain(|(p, _)| *p != pid);
}

/// Checks whether `ITIMER_REAL` for `rt.pid` has expired at `now_ns`,
/// rescheduling repeating intervals and raising `SIGALRM` (14).
pub(crate) fn check_expired_itimers(rt: &mut KernelSyscallRuntime, now_ns: u64) -> Option<u32> {
    let deadline = get_deadline(rt.pid, ITIMER_REAL)?;
    if now_ns < deadline {
        return None;
    }
    let interval_ns = timeval_to_ns(rt.signal.lock().itimers[ITIMER_REAL].it_interval);
    if interval_ns > 0 {
        let next_dl = now_ns.saturating_add(interval_ns);
        set_deadline(rt.pid, ITIMER_REAL, Some(next_dl));
        rt.signal.lock().itimers[ITIMER_REAL].it_value = ns_to_timeval(interval_ns);
    } else {
        set_deadline(rt.pid, ITIMER_REAL, None);
        rt.signal.lock().itimers[ITIMER_REAL].it_value = Timeval::default();
    }
    rt.sig_pending |= 1u64 << (SIGALRM - 1);
    Some(SIGALRM)
}

pub(crate) fn sys_getitimer(
    rt: &mut KernelSyscallRuntime,
    which: i32,
    curr_value: usize,
) -> Result<usize, Errno> {
    let idx = usize::try_from(which).map_err(|_| Errno::EINVAL)?;
    if idx >= 3 {
        return Err(Errno::EINVAL);
    }
    if curr_value == 0 {
        return Err(Errno::EFAULT);
    }
    let mut val = rt.signal.lock().itimers[idx];
    if let Some(dl) = get_deadline(rt.pid, idx) {
        val.it_value = ns_to_timeval(dl.saturating_sub(timer::uptime_ns()));
    }
    uaccess::write_user_val(curr_value, val)?;
    Ok(0)
}

pub(crate) fn sys_setitimer(
    rt: &mut KernelSyscallRuntime,
    which: i32,
    new_value: usize,
    old_value: usize,
) -> Result<usize, Errno> {
    let idx = usize::try_from(which).map_err(|_| Errno::EINVAL)?;
    if idx >= 3 {
        return Err(Errno::EINVAL);
    }
    if old_value != 0 {
        let mut prev = rt.signal.lock().itimers[idx];
        if let Some(dl) = get_deadline(rt.pid, idx) {
            prev.it_value = ns_to_timeval(dl.saturating_sub(timer::uptime_ns()));
        }
        uaccess::write_user_val(old_value, prev)?;
    }
    if new_value != 0 {
        let v: ItimerVal = uaccess::read_user_val(new_value)?;
        if v.it_value.tv_usec < 0
            || v.it_value.tv_usec >= 1_000_000
            || v.it_interval.tv_usec < 0
            || v.it_interval.tv_usec >= 1_000_000
        {
            return Err(Errno::EINVAL);
        }
        rt.signal.lock().itimers[idx] = v;
        let val_ns = timeval_to_ns(v.it_value);
        let dl = if val_ns > 0 {
            Some(timer::uptime_ns().saturating_add(val_ns))
        } else {
            None
        };
        set_deadline(rt.pid, idx, dl);
    }
    Ok(0)
}

impl KernelSyscallRuntime {
    /// Checks `ITIMER_REAL` expiry at `now_ns`, raising `SIGALRM` when elapsed.
    pub fn check_expired_itimers(&mut self, now_ns: u64) -> Option<u32> {
        check_expired_itimers(self, now_ns)
    }

    /// Clears armed interval timers for exiting `pid`.
    pub fn clear_itimers_on_exit(&self, pid: u64) {
        clear_itimers_on_exit(pid);
    }
}
