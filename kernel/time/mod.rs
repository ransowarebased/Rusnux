//! Timekeeping, timers, and preemptive tick helpers.

use crate::runtime::CAP_SYS_TIME;
use crate::{signal, task, uaccess, KernelSyscallRuntime};

pub(crate) mod hrtimer;
pub(crate) mod itimer;
#[path = "posix-timers.rs"]
pub(crate) mod posix_timers;
#[path = "tick-common.rs"]
pub mod tick;
// Matches the upstream `kernel/time/time.rs` filename without renaming or `#[path]`.
#[allow(clippy::module_inception)]
pub(crate) mod time;

pub(crate) use self::time::{sys_adjtimex, sys_gettimeofday};
