//! Wait and wake operations.

use crate::task::{self, WaitReason, WaitRequest};
use crate::KernelSyscallRuntime;
use rusnux_linux::uaccess;
use rusnux_linux_compat::errno::Errno;

/// Sleeps on `key` if the futex still holds `expected`. The result of a wait
/// that a signal or `deadline_ns` ends is set on wakeup.
pub(super) fn wait(
    rt: &KernelSyscallRuntime,
    uaddr: usize,
    expected: u32,
    key: u64,
    bitset: u32,
    deadline_ns: Option<u64>,
) -> Result<usize, Errno> {
    if uaccess::read_user_u32_volatile(uaddr)? != expected || !rt.may_block {
        return Err(Errno::EAGAIN);
    }
    task::request_block(WaitRequest {
        reason: WaitReason::Futex { key, bitset },
        deadline_ns,
    });
    Ok(0)
}

pub(super) fn wake(key: u64, bitset: u32, limit: u32) -> usize {
    task::wake_up(WaitReason::Futex { key, bitset }, limit as usize)
}
