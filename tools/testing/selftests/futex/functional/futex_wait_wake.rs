//! Exercise the AArch64 dispatch path with two distinct futex words.

use rusnux_kernel_core::runtime::KernelSyscallRuntime;
use rusnux_linux_compat::{dispatch_syscall, errno::Errno, syscall_nr::SYS_FUTEX, FutexOp};

pub(crate) fn run(rt: &mut KernelSyscallRuntime) -> bool {
    let words = [7u32, 7u32];
    let a = words.as_ptr() as usize;
    let b = core::ptr::addr_of!(words[1]) as usize;
    let mut call = |addr, op: u32, value| {
        let op = (op | FutexOp::PRIVATE_FLAG) as usize;
        dispatch_syscall(rt, SYS_FUTEX, [addr, op, value, 0, 0, 0])
    };
    call(a + 1, FutexOp::WAIT, 7) == Errno::EINVAL.as_isize()
        && call(a, FutexOp::WAIT, 6) == Errno::EAGAIN.as_isize()
        && call(a, FutexOp::WAKE, 1) == 0
        && call(a, FutexOp::WAIT, 7) == 0
        && call(b, FutexOp::WAIT, 7) == 0
        && call(a, FutexOp::WAIT, 7) == 0
        && call(a, FutexOp::WAKE, 0) == 0
        && call(a, FutexOp::WAKE, 1) == 1
        && call(a, FutexOp::WAKE, 3) == 1
        && call(a, FutexOp::WAKE, 1) == 0
        && call(b, FutexOp::WAKE, 1) == 1
        && call(b, FutexOp::WAKE, 1) == 0
}
