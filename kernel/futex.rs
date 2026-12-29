use super::{uaccess, KernelSyscallRuntime};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::FutexOp;

#[derive(Clone, Copy, Debug)]
pub(super) struct FutexWaiter {
    uaddr: usize,
    tid: u64,
    active: bool,
}

impl FutexWaiter {
    pub(super) const fn empty() -> Self {
        Self {
            uaddr: 0,
            tid: 0,
            active: false,
        }
    }
}

pub(super) fn sys_set_robust_list(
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

pub(super) fn sys_futex(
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
    let cmd = FutexOp::new(op).cmd();
    match cmd {
        FutexOp::WAIT | FutexOp::WAIT_BITSET => {
            let cur = uaccess::read_user_u32_volatile(uaddr)?;
            if cur != val {
                return Err(Errno::EAGAIN);
            }
            // Record waiter slot (single-threaded EL0 smoke returns ETIMEDOUT/0
            // rather than deadlocking the CPU when no peer thread exists).
            for slot in rt.futex_waiters.iter_mut() {
                if !slot.active {
                    *slot = FutexWaiter {
                        uaddr,
                        tid: rt.tid,
                        active: true,
                    };
                    break;
                }
            }
            Ok(0)
        }
        FutexOp::WAKE | FutexOp::WAKE_BITSET => {
            let mut woken = 0usize;
            for slot in rt.futex_waiters.iter_mut() {
                if woken >= val as usize {
                    break;
                }
                if slot.active && slot.uaddr == uaddr {
                    slot.active = false;
                    let _ = rt.scheduler.wake(slot.tid);
                    woken += 1;
                }
            }
            Ok(woken)
        }
        _ => Err(Errno::ENOSYS),
    }
}
