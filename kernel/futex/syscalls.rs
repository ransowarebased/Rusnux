//! Validate the ABI arguments before touching the futex queue.

use super::waitwake;
use crate::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::FutexOp;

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
    _timeout: usize,
    _uaddr2: usize,
    _val3: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if uaddr == 0 || (uaddr & 3) != 0 {
        return Err(Errno::EINVAL);
    }
    match FutexOp::new(op).cmd() {
        FutexOp::WAIT | FutexOp::WAIT_BITSET => waitwake::wait(rt, uaddr, val),
        FutexOp::WAKE | FutexOp::WAKE_BITSET => Ok(waitwake::wake(rt, uaddr, val)),
        _ => Err(Errno::ENOSYS),
    }
}
