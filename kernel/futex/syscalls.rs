//! Validate the ABI arguments before waiting or waking.

use rusnux_linux::uaccess;
use super::{futex_key, waitwake, FUTEX_BITSET_MATCH_ANY};
use crate::KernelSyscallRuntime;
use rusnux_arch::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{FutexOp, Timespec};

fn parse_timeout_ns(timeout_ptr: usize, absolute: bool) -> Result<Option<u64>, Errno> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let ts: Timespec = uaccess::read_user_val(timeout_ptr)?;
    let sec = u64::try_from(ts.tv_sec).map_err(|_| Errno::EINVAL)?;
    let nsec = u64::try_from(ts.tv_nsec).map_err(|_| Errno::EINVAL)?;
    if nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    let ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
    let deadline = if absolute {
        ns
    } else {
        timer::uptime_ns().saturating_add(ns)
    };
    Ok(Some(deadline))
}

pub(crate) fn sys_set_robust_list(
    rt: &mut KernelSyscallRuntime,
    head: usize,
    len: usize,
) -> Result<usize, Errno> {
    if len != 24 {
        return Err(Errno::EINVAL);
    }
    rt.robust_list_head = head;
    rt.robust_list_len = len;
    Ok(0)
}

pub(crate) fn sys_get_robust_list(
    rt: &mut KernelSyscallRuntime,
    pid: i32,
    head_ptr: usize,
    len_ptr: usize,
) -> Result<usize, Errno> {
    let target = u64::try_from(pid).map_err(|_| Errno::EINVAL)?;
    if target != 0 && target != rt.tid && target != rt.pid {
        return Err(Errno::ESRCH);
    }
    if head_ptr == 0 || len_ptr == 0 {
        return Err(Errno::EFAULT);
    }
    uaccess::write_user_val(head_ptr, rt.robust_list_head)?;
    uaccess::write_user_val(len_ptr, rt.robust_list_len)?;
    Ok(0)
}

pub(crate) fn sys_futex(
    rt: &mut KernelSyscallRuntime,
    uaddr: usize,
    op: u32,
    val: u32,
    timeout: usize,
    _uaddr2: usize,
    val3: u32,
) -> Result<usize, Errno> {
    if uaddr == 0 || (uaddr & 3) != 0 {
        return Err(Errno::EINVAL);
    }
    let key = futex_key(rt, uaddr, op);
    match FutexOp::new(op).cmd() {
        FutexOp::WAIT => {
            let deadline_ns = parse_timeout_ns(timeout, false)?;
            waitwake::wait(rt, uaddr, val, key, FUTEX_BITSET_MATCH_ANY, deadline_ns)
        }
        FutexOp::WAIT_BITSET => {
            if val3 == 0 {
                return Err(Errno::EINVAL);
            }
            let deadline_ns = parse_timeout_ns(timeout, true)?;
            waitwake::wait(rt, uaddr, val, key, val3, deadline_ns)
        }
        FutexOp::WAKE => Ok(waitwake::wake(key, FUTEX_BITSET_MATCH_ANY, val)),
        FutexOp::WAKE_BITSET => {
            if val3 == 0 {
                return Err(Errno::EINVAL);
            }
            Ok(waitwake::wake(key, val3, val))
        }
        _ => Err(Errno::ENOSYS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robust_list_round_trip_and_validation() {
        let mut rt = KernelSyscallRuntime::new();
        assert_eq!(sys_set_robust_list(&mut rt, 0x40_1000, 16), Err(Errno::EINVAL));
        assert_eq!(sys_set_robust_list(&mut rt, 0x40_1000, 24), Ok(0));

        let mut head = 0usize;
        let mut len = 0usize;
        let head_ptr = core::ptr::addr_of_mut!(head) as usize;
        let len_ptr = core::ptr::addr_of_mut!(len) as usize;

        assert_eq!(sys_get_robust_list(&mut rt, -1, head_ptr, len_ptr), Err(Errno::EINVAL));
        assert_eq!(sys_get_robust_list(&mut rt, 999, head_ptr, len_ptr), Err(Errno::ESRCH));
        assert_eq!(sys_get_robust_list(&mut rt, 0, 0, len_ptr), Err(Errno::EFAULT));
        assert_eq!(sys_get_robust_list(&mut rt, 0, head_ptr, 0), Err(Errno::EFAULT));

        assert_eq!(sys_get_robust_list(&mut rt, 0, head_ptr, len_ptr), Ok(0));
        assert_eq!((head, len), (0x40_1000, 24));

        head = 0;
        len = 0;
        let pid = rt.pid as i32;
        assert_eq!(sys_get_robust_list(&mut rt, pid, head_ptr, len_ptr), Ok(0));
        assert_eq!((head, len), (0x40_1000, 24));
    }
}
