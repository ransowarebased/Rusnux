use rusnux_linux::uaccess;
use super::KernelSyscallRuntime;
use core::mem::size_of;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

use rusnux_uapi::linux::sched::*;
const SCHED_MAX_POLICY: i32 = 6;

const _: () = assert!(size_of::<SchedParam>() == 4);

/// The run queue switches to the next task when this call returns.
pub(crate) fn sys_sched_yield(_rt: &mut KernelSyscallRuntime) -> usize {
    0
}

pub(crate) fn sys_sched_setparam(
    _rt: &mut KernelSyscallRuntime,
    _pid: i32,
    _param: usize,
) -> usize {
    0
}

pub(crate) fn sys_sched_setscheduler(
    _rt: &mut KernelSyscallRuntime,
    _pid: i32,
    policy: i32,
    _param: usize,
) -> Result<usize, Errno> {
    if !(SCHED_NORMAL..=SCHED_MAX_POLICY).contains(&policy) {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}

pub(crate) fn sys_sched_getscheduler(_rt: &mut KernelSyscallRuntime, _pid: i32) -> usize {
    SCHED_NORMAL as usize
}

pub(crate) fn sys_sched_getparam(
    _rt: &mut KernelSyscallRuntime,
    _pid: i32,
    param: usize,
) -> Result<usize, Errno> {
    if param == 0 {
        return Err(Errno::EINVAL);
    }
    uaccess::write_user_val(param, SchedParam { sched_priority: 0 })?;
    Ok(0)
}

pub(crate) fn sys_sched_get_priority_max(
    _rt: &mut KernelSyscallRuntime,
    policy: i32,
) -> Result<usize, Errno> {
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(99),
        SCHED_NORMAL..=SCHED_MAX_POLICY => Ok(0),
        _ => Err(Errno::EINVAL),
    }
}

pub(crate) fn sys_sched_get_priority_min(
    _rt: &mut KernelSyscallRuntime,
    policy: i32,
) -> Result<usize, Errno> {
    match policy {
        SCHED_FIFO | SCHED_RR => Ok(1),
        SCHED_NORMAL..=SCHED_MAX_POLICY => Ok(0),
        _ => Err(Errno::EINVAL),
    }
}

pub(crate) fn sys_sched_rr_get_interval(
    _rt: &mut KernelSyscallRuntime,
    _pid: i32,
    interval: usize,
) -> Result<usize, Errno> {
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

pub(crate) fn write_affinity_mask(len: usize, mask_ptr: usize, cpu_mask: u64) -> Result<usize, Errno> {
    if len < size_of::<u64>() {
        return Err(Errno::EINVAL);
    }
    if mask_ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let bytes = cpu_mask.to_le_bytes();
    let copy_len = len.min(128);
    uaccess::validate_user_range(mask_ptr, copy_len, true)?;
    uaccess::copy_to_user(mask_ptr, &bytes)?;
    if copy_len > bytes.len() {
        let zeros = [0u8; 32];
        let mut off = bytes.len();
        while off < copy_len {
            let take = (copy_len - off).min(zeros.len());
            uaccess::copy_to_user(mask_ptr + off, &zeros[..take])?;
            off += take;
        }
    }
    Ok(size_of::<u64>())
}

pub(crate) fn read_and_validate_affinity_mask(len: usize, mask_ptr: usize) -> Result<u64, Errno> {
    if len == 0 {
        return Err(Errno::EINVAL);
    }
    if mask_ptr == 0 {
        return Err(Errno::EFAULT);
    }
    let mut raw = [0u8; size_of::<u64>()];
    let take = len.min(raw.len());
    uaccess::copy_from_user(mask_ptr, &mut raw[..take])?;
    let requested = u64::from_le_bytes(raw);
    let effective = requested & crate::task::sched_online_mask();
    if effective == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(effective)
}

pub(crate) fn sys_sched_getaffinity(
    rt: &mut KernelSyscallRuntime,
    pid: i32,
    len: usize,
    mask: usize,
) -> Result<usize, Errno> {
    if pid != 0 && u64::try_from(pid).ok() != Some(rt.pid) {
        return Err(Errno::ESRCH);
    }
    let online = crate::task::sched_online_mask();
    let effective = online & rt.cpu_mask;
    write_affinity_mask(len, mask, if effective == 0 { online } else { effective })
}

pub(crate) fn sys_sched_setaffinity(
    rt: &mut KernelSyscallRuntime,
    pid: i32,
    len: usize,
    mask: usize,
) -> Result<usize, Errno> {
    if pid != 0 && u64::try_from(pid).ok() != Some(rt.pid) {
        return Err(Errno::ESRCH);
    }
    let effective = read_and_validate_affinity_mask(len, mask)?;
    rt.cpu_mask = effective;
    Ok(0)
}
