//! Futex keys: private `(pid, uaddr)` or shared physical address. Waiters are
//! the tasks whose wait reason holds the key.

use crate::runtime::KernelSyscallRuntime;
use rusnux_arch::{mmu, usermode};
use rusnux_linux_compat::types::FutexOp;

/// Default bitset matching all waiters for `FUTEX_WAIT` / `FUTEX_WAKE`.
pub(crate) const FUTEX_BITSET_MATCH_ANY: u32 = u32::MAX;

/// Computes the futex wait-queue key for `uaddr` and `op`.
///
/// Private futexes (`FUTEX_PRIVATE_FLAG`) are namespaced by `(pid << 48) | uaddr`.
/// Shared futexes translate `uaddr` to its physical address in an active
/// userspace syscall, falling back to `uaddr` when translation is unavailable.
pub(crate) fn futex_key(rt: &KernelSyscallRuntime, uaddr: usize, op: u32) -> u64 {
    if FutexOp::new(op).is_private() {
        (rt.pid << 48) | ((uaddr as u64) & 0x0000_FFFF_FFFF_FFFF)
    } else if let Some(pa) = translate_user_pa(uaddr) {
        pa
    } else {
        uaddr as u64
    }
}

fn translate_user_pa(va: usize) -> Option<u64> {
    if !usermode::is_user_mode_active() {
        return None;
    }
    mmu::translate_user_pa(va)
}
