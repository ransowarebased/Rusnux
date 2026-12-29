//! Bounded per-process futex queue. The runtime lock serializes access.

use crate::runtime::MAX_FUTEX_WAITERS;
use crate::task::TaskId;

#[path = "syscalls.rs"]
mod syscalls;
#[path = "waitwake.rs"]
mod waitwake;
pub(crate) use syscalls::{sys_futex, sys_set_robust_list};

#[derive(Clone, Copy)]
struct Waiter {
    uaddr: usize,
    tid: TaskId,
}

pub(crate) struct FutexQueue {
    slots: [Option<Waiter>; MAX_FUTEX_WAITERS],
}

impl FutexQueue {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [None; MAX_FUTEX_WAITERS],
        }
    }

    fn enqueue(&mut self, uaddr: usize, tid: TaskId) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.is_none()) {
            *slot = Some(Waiter { uaddr, tid });
        }
    }

    fn dequeue(&mut self, uaddr: usize, limit: usize) -> impl Iterator<Item = TaskId> + '_ {
        self.slots
            .iter_mut()
            .filter(move |slot| slot.is_some_and(|w| w.uaddr == uaddr))
            .take(limit)
            .filter_map(|slot| slot.take().map(|waiter| waiter.tid))
    }
}
