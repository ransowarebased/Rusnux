#![no_std]
//! Runtime integration for the Rusnux kernel. The subsystem crates own
//! reusable operations. Their runtime modules bind them to the current task.

extern crate alloc;

mod kernel;
pub use kernel::lib::*;

/// Kernel log.
pub mod log {
    pub use rusnux_printk::*;
}
/// The firmware device tree in sysfs.
pub mod of_kobj {
    pub use crate::runtime::publish_firmware_tree;
    pub use rusnux_of::kobj::OfKobjOps;
}
/// Random numbers.
pub mod rng {
    pub use rusnux_char::getrandom::getrandom;
    pub use rusnux_char::random::*;
}
pub use kernel::{platform_ops, reboot, rseq, runtime, seccomp, task, tick, watchdog};
pub use kernel::time::{set_wall_clock_epoch, wall_clock_epoch};
#[cfg(feature = "selftests")]
pub use kernel::selftest;
pub(crate) use kernel::{
    cred, entry, exit, fork, itimer, nsproxy, ptrace, signal, sys, trace, user_entry, wait,
};

pub use fork::prepare_init;
pub use task::{end_init, end_init_with_root};
pub use exit::child_fault;
pub use user_entry::do_syscall;
pub use rusnux_mm::memory::{
    current_root_pt, current_root_pt_for, is_root_active_on_any_cpu, kernel_root_pt,
    set_current_root_pt, set_current_root_pt_for, set_kernel_root_pt, switch_to_kernel_root,
    UserLayout, KERNEL_ROOT_PT_PA, ROOT_PT_PA,
};

// The syscall implementations share process state inside this crate.
// Keep the public runtime API stable for the boot and board crates.
use runtime::*;

use rusnux_lib::global;

pub(crate) use rusnux_drv_android::ashmem::ashmem_file;
pub(crate) use rusnux_tty as tty_io;
pub(crate) use rusnux_security::selinux::hooks as selinux_hooks;

use rusnux_arch::abi::fcntl as fcntl_flags;
