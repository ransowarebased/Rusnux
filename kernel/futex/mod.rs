//! Bounded futex wait queue and `futex(2)` / `set_robust_list(2)` syscalls.

mod core;
mod syscalls;
mod waitwake;

pub(crate) use self::core::{futex_key, FUTEX_BITSET_MATCH_ANY, FUTEX_QUEUE};
pub(crate) use syscalls::{sys_futex, sys_set_robust_list};
