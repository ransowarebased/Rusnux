//! Validate the ABI arguments before touching the futex queue.

use super::{futex_key, waitwake, FUTEX_BITSET_MATCH_ANY};
use crate::{uaccess, KernelSyscallRuntime};
use rusnux_arch_aarch64::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{FutexOp, Timespec};

fn parse_timeout_ns(timeout_ptr: usize, absolute: bool) -> Result<Option<u64>, Errno> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let ts: Timespec = uaccess::read_user_val(timeout_ptr)?;
    if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
        return Err(Errno::EINVAL);
    }
    let ns = (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64);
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
    rt.seccomp_guard()?;
    if len != 24 {
        return Err(Errno::EINVAL);
    }
    rt.robust_list_head = head;
    rt.robust_list_len = len;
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
    rt.seccomp_guard()?;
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
        FutexOp::WAKE => Ok(waitwake::wake(rt, key, FUTEX_BITSET_MATCH_ANY, val)),
        FutexOp::WAKE_BITSET => {
            if val3 == 0 {
                return Err(Errno::EINVAL);
            }
            Ok(waitwake::wake(rt, key, val3, val))
        }
        _ => Err(Errno::ENOSYS),
    }
}
