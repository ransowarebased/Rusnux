//! The `futex(2)` / `set_robust_list(2)` syscalls.

mod core;
mod syscalls;
mod waitwake;

pub(crate) use self::core::{futex_key, FUTEX_BITSET_MATCH_ANY};
pub(crate) use syscalls::{sys_futex, sys_get_robust_list, sys_set_robust_list};
