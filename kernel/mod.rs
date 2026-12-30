//! Core kernel runtime modules and syscall dispatch glue.

use crate::{
    bpf_syscall, d_path, eventfd, eventpoll, exec, fcntl, file, ioctl, log, mmap, namei,
    namespace, open, pipe, read_write, readdir, rng, select, socket, stat, statfs, uaccess,
    utimes, xattr,
};
use runtime::*;
use rusnux_uapi::linux::prctl::*;
use rusnux_uapi::linux::seccomp::*;

pub(crate) mod lib;

pub(crate) mod adapters;
pub(crate) mod capability;
pub(crate) mod cred;
pub(crate) mod entry;
pub(crate) mod exec_domain;
pub(crate) mod exit;
pub(crate) mod fork;
pub(crate) mod fs_runtime;
pub(crate) mod futex;
pub(crate) mod groups;
pub(crate) mod nsproxy;
pub mod platform_ops;
pub(crate) mod ptrace;
pub mod reboot;
pub mod runtime;
pub(crate) mod sched;
pub mod seccomp;
#[cfg(feature = "selftests")]
pub mod selftest;
pub(crate) mod signal;
pub(crate) mod sys;
mod syscalls;
pub(crate) mod time;
pub(crate) mod trace;
pub mod watchdog;

pub(crate) use entry::user as user_entry;
pub use sched::core as task;
pub(crate) use sched::wait;
pub(crate) use time::{hrtimer, itimer, posix_timers};
pub use time::tick;
