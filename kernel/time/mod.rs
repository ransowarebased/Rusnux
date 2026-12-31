//! Timekeeping, timers, and preemptive tick helpers.

use crate::runtime::CAP_SYS_TIME;
use crate::{signal, task, KernelSyscallRuntime};

pub(crate) mod hrtimer;
pub(crate) mod itimer;
pub(crate) mod posix_timers;
pub mod tick_common;
pub use tick_common as tick;
pub(crate) mod time_syscalls;

pub use self::posix_timers::{set_wall_clock_epoch, wall_clock_epoch};
pub(crate) use self::time_syscalls::{sys_adjtimex, sys_gettimeofday};
