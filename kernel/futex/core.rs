//! Bounded futex wait queue keyed by private `(pid, uaddr)` or shared PA.
//! The queue is global and guarded by its own lock, a leaf in the lock order.

use crate::global::Global;
use crate::runtime::{KernelSyscallRuntime, MAX_FUTEX_WAITERS};
use crate::task::TaskId;
use rusnux_arch::{mmu, usermode};
use rusnux_linux_compat::types::FutexOp;

#[path = "syscalls.rs"]
mod syscalls;
#[path = "waitwake.rs"]
mod waitwake;
pub(crate) use syscalls::{sys_futex, sys_set_robust_list};

/// Default bitset matching all waiters for `FUTEX_WAIT` / `FUTEX_WAKE`.
pub(crate) const FUTEX_BITSET_MATCH_ANY: u32 = u32::MAX;

#[derive(Clone, Copy)]
struct Waiter {
    key: u64,
    bitset: u32,
    tid: TaskId,
}

pub(crate) static FUTEX_QUEUE: Global<FutexQueue> = Global::new(FutexQueue::new);

pub(crate) struct FutexQueue {
    slots: [Option<Waiter>; MAX_FUTEX_WAITERS],
}

impl FutexQueue {
    const fn new() -> Self {
        Self {
            slots: [None; MAX_FUTEX_WAITERS],
        }
    }

    fn enqueue(&mut self, key: u64, bitset: u32, tid: TaskId) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) {
            *slot = Some(Waiter { key, bitset, tid });
        }
    }

    fn dequeue(
        &mut self,
        key: u64,
        bitset: u32,
        limit: usize,
    ) -> impl Iterator<Item = TaskId> + '_ {
        self.slots
            .iter_mut()
            .filter(move |slot| slot.is_some_and(|w| w.key == key && (w.bitset & bitset) != 0))
            .take(limit)
            .filter_map(|slot| slot.take().map(|waiter| waiter.tid))
    }

    #[allow(dead_code)]
    pub(crate) fn remove_waiter(&mut self, tid: TaskId) {
        for slot in &mut self.slots {
            if slot.is_some_and(|w| w.tid == tid) {
                *slot = None;
            }
        }
    }
}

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
