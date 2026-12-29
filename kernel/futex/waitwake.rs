//! Wait and wake operations for the single-threaded EL0 runner.

use crate::{uaccess, KernelSyscallRuntime};
use rusnux_linux_compat::errno::Errno;

pub(super) fn wait(
    rt: &mut KernelSyscallRuntime,
    uaddr: usize,
    expected: u32,
) -> Result<usize, Errno> {
    if uaccess::read_user_u32_volatile(uaddr)? != expected {
        return Err(Errno::EAGAIN);
    }
    // No concurrent peer can run while the caller is in EL1. Record the
    // wait if space permits and return immediately, as in the EL0 smoke test.
    rt.futex_waiters.enqueue(uaddr, rt.tid);
    Ok(0)
}

pub(super) fn wake(rt: &mut KernelSyscallRuntime, uaddr: usize, limit: u32) -> usize {
    let mut woken = 0;
    for tid in rt.futex_waiters.dequeue(uaddr, limit as usize) {
        let _ = rt.scheduler.wake(tid);
        woken += 1;
    }
    woken
}
