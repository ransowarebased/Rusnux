//! Wait and wake operations supporting both EL1 selftests and EL0 blocking.

use crate::task::{self, WaitReason, WaitRequest};
use crate::{signal, uaccess, KernelSyscallRuntime};
use rusnux_linux_compat::errno::Errno;

pub(super) fn wait(
    rt: &mut KernelSyscallRuntime,
    uaddr: usize,
    expected: u32,
    key: u64,
    bitset: u32,
    deadline_ns: Option<u64>,
) -> Result<usize, Errno> {
    if uaccess::read_user_u32_volatile(uaddr)? != expected {
        return Err(Errno::EAGAIN);
    }
    // Single-threaded EL1 selftests run with `unwind_on_exit == false` and
    // expect `FUTEX_WAIT` to enqueue and return `Ok(0)` immediately.
    if !rt.unwind_on_exit {
        rt.futex_waiters.enqueue(key, bitset, rt.tid);
        return Ok(0);
    }
    if signal::has_unmasked_pending(rt) {
        return Err(Errno::EINTR);
    }
    rt.futex_waiters.enqueue(key, bitset, rt.tid);
    let reason = WaitReason::Futex { key, bitset };
    let _ = rt.scheduler.block_task_with(rt.tid, reason, deadline_ns);
    task::request_block(WaitRequest {
        reason,
        deadline_ns,
    });
    Ok(0)
}

pub(super) fn wake(rt: &mut KernelSyscallRuntime, key: u64, bitset: u32, limit: u32) -> usize {
    let max = limit as usize;
    if max == 0 {
        return 0;
    }
    let mut woken = 0usize;
    for tid in rt.futex_waiters.dequeue(key, bitset, max) {
        let _ = rt.scheduler.wake_by_id(tid);
        let _ = task::wake_tid(tid);
        woken += 1;
    }
    if woken < max {
        woken += task::wake_futex_waiters(key, bitset, max - woken);
    }
    woken
}
