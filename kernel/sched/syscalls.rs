use super::{uaccess, KernelSyscallRuntime};
use core::mem::size_of;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

// Linux scheduling policy constants (`sched_*`).
pub(super) const SCHED_NORMAL: i32 = 0;
pub(super) const SCHED_FIFO: i32 = 1;
pub(super) const SCHED_RR: i32 = 2;
const SCHED_MAX_POLICY: i32 = 6;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SchedParam {
    pub(super) sched_priority: i32,
}

const _: () = assert!(size_of::<SchedParam>() == 4);

pub(super) fn sys_sched_yield(rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if rt.unwind_on_exit
        && (crate::task::SCHEDULER.lock().has_runnable_other(rt.tid)
            || crate::task::has_other_runnable_task(rt.tid))
    {
        crate::task::SCHEDULER.lock().set_need_resched(rt.tid);
    }
    Ok(0)
}

pub(super) fn sys_sched_setparam(
    rt: &mut KernelSyscallRuntime,
    _pid: i32,
    _param: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}

pub(super) fn sys_sched_setscheduler(
    rt: &mut KernelSyscallRuntime,
    _pid: i32,
    policy: i32,
    _param: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !(SCHED_NORMAL..=SCHED_MAX_POLICY).contains(&policy) {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}

pub(super) fn sys_sched_getscheduler(
    rt: &mut KernelSyscallRuntime,
    _pid: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(SCHED_NORMAL as usize)
}

pub(super) fn sys_sched_getparam(
    rt: &mut KernelSyscallRuntime,
    _pid: i32,
    param: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if param == 0 {
        return Err(Errno::EINVAL);
    }
    uaccess::write_user_val(param, SchedParam { sched_priority: 0 })?;
    Ok(0)
}

pub(super) fn sys_sched_get_priority_max(
    rt: &mut KernelSyscallRuntime,
    policy: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(99),
        SCHED_NORMAL..=SCHED_MAX_POLICY => Ok(0),
        _ => Err(Errno::EINVAL),
    }
}

pub(super) fn sys_sched_get_priority_min(
    rt: &mut KernelSyscallRuntime,
    policy: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(1),
        SCHED_NORMAL..=SCHED_MAX_POLICY => Ok(0),
        _ => Err(Errno::EINVAL),
    }
}

pub(super) fn sys_sched_rr_get_interval(
    rt: &mut KernelSyscallRuntime,
    _pid: i32,
    interval: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if interval == 0 {
        return Err(Errno::EFAULT);
    }
    uaccess::write_user_val(
        interval,
        Timespec {
            tv_sec: 0,
            tv_nsec: 10_000_000,
        },
    )?;
    Ok(0)
}

pub(super) fn sys_sched_getaffinity(
    rt: &mut KernelSyscallRuntime,
    _pid: i32,
    len: usize,
    mask: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if len < size_of::<u64>() {
        return Err(Errno::EINVAL);
    }
    if mask == 0 {
        return Err(Errno::EFAULT);
    }
    let ncpus = crate::runtime::DEFAULT_CPU_COUNT.clamp(1, 64);
    let cpu_mask: u64 = if ncpus >= 64 {
        u64::MAX
    } else {
        (1u64 << ncpus) - 1
    };
    let bytes = cpu_mask.to_le_bytes();
    let copy_len = len.min(128);
    uaccess::validate_user_range(mask, copy_len, true)?;
    uaccess::copy_to_user(mask, &bytes)?;
    if copy_len > bytes.len() {
        let zeros = [0u8; 32];
        let mut off = bytes.len();
        while off < copy_len {
            let take = (copy_len - off).min(zeros.len());
            uaccess::copy_to_user(mask + off, &zeros[..take])?;
            off += take;
        }
    }
    Ok(size_of::<u64>())
}

pub(super) fn sys_sched_setaffinity(
    rt: &mut KernelSyscallRuntime,
    _pid: i32,
    _len: usize,
    _mask: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    Ok(0)
}
