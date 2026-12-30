//! Exercise the AArch64 dispatch path with two distinct futex words. A wait
//! posts a sleep; waking real sleepers is tested in `kernel/sched/core.rs`.

use rusnux_kernel_core::runtime::KernelSyscallRuntime;
use rusnux_kernel_core::task::{self, WaitReason};
use rusnux_linux_compat::{dispatch_syscall, errno::Errno, syscall_nr::SYS_FUTEX, FutexOp};

pub(crate) fn run(rt: &mut KernelSyscallRuntime) -> bool {
    let words = [7u32, 7u32];
    let a = words.as_ptr() as usize;
    let b = core::ptr::addr_of!(words[1]) as usize;
    let mut call = |addr, op: u32, value| {
        let op = (op | FutexOp::PRIVATE_FLAG) as usize;
        rt.may_block = true;
        let result = dispatch_syscall(rt, SYS_FUTEX, [addr, op, value, 0, 0, 0]);
        rt.may_block = false;
        let key = match task::take_pending_block().map(|request| request.reason) {
            Some(WaitReason::Futex { key, .. }) => Some(key),
            _ => None,
        };
        (result, key)
    };
    let (first, key_a) = call(a, FutexOp::WAIT, 7);
    let (second, key_b) = call(b, FutexOp::WAIT, 7);
    first == 0
        && second == 0
        && key_a.is_some()
        && key_b.is_some()
        && key_a != key_b
        && call(a + 1, FutexOp::WAIT, 7) == (Errno::EINVAL.as_isize(), None)
        && call(a, FutexOp::WAIT, 6) == (Errno::EAGAIN.as_isize(), None)
        && call(a, FutexOp::WAKE, 1) == (0, None)
}
