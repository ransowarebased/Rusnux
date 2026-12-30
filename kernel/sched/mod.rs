//! Scheduler core, wait/wake hooks, and scheduling syscalls.

use crate::{uaccess, KernelSyscallRuntime};

pub mod core;
pub(crate) mod syscalls;
pub(crate) mod wait;

pub(crate) use syscalls::{
    sys_sched_get_priority_max, sys_sched_get_priority_min, sys_sched_getaffinity,
    sys_sched_getparam, sys_sched_getscheduler, sys_sched_rr_get_interval, sys_sched_setaffinity,
    sys_sched_setparam, sys_sched_setscheduler, sys_sched_yield,
};
