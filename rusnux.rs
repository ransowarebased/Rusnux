#![no_std]
//! Runtime integration for the Rusnux kernel. The subsystem crates own
//! reusable operations. Their runtime modules bind them to the current task.

extern crate alloc;

mod kernel;
pub use kernel::lib::*;

// Per-architecture objects, the role of Linux `arch/$(SRCARCH)/Makefile`.
// Hosted tests use the AArch64 ABI.
#[cfg_attr(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")), path = "arch/x86/kernel/signal.rs")]
#[cfg_attr(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))), path = "arch/arm64/kernel/signal.rs")]
mod arch_signal;
#[path = "mm/memory.rs"]
mod memory;
#[path = "fs/runtime/mod.rs"]
mod fs_runtime;
use fs_runtime::{
    char_dev, d_path, elf_load, eventfd, eventpoll, exec, file, file_table, namei, namespace, open,
    pipe, proc_namespaces as procns, read_write, readdir, select, stat, statfs, utimes, xattr,
};
#[path = "kernel/printk/syslog.rs"]
pub mod log;
#[path = "drivers/of/runtime.rs"]
pub mod of_kobj;
#[path = "drivers/char/getrandom.rs"]
pub mod rng;
pub use kernel::{platform_ops, reboot, runtime, seccomp, task, tick, watchdog};
#[cfg(feature = "selftests")]
pub use kernel::selftest;
#[cfg(feature = "selftests")]
pub(crate) use kernel::futex;
pub(crate) use kernel::{
    cred, entry, exit, fork, itimer, nsproxy, ptrace, signal, sys, trace, user_entry, wait,
};
#[path = "drivers/input/misc/reset_keys.rs"]
mod reset_keys;

pub use exec::prepare_init;
pub use exit::child_fault;
pub use user_entry::{user_syscall, user_syscall as el0_syscall};
pub use memory::{UserLayout, ROOT_PT_PA};

// The syscall implementations share process state inside this crate.
// Keep the public runtime API stable for the boot and board crates.
use fcntl_flags::*;
use poll_flags::*;
use runtime::*;
use stat_flags::*;

use rusnux_lib::global;

#[path = "lib/usercopy.rs"]
mod uaccess;
pub(crate) use rusnux_drv_android::ashmem::ashmem_file;
pub(crate) use rusnux_fs::ext4_file;
pub(crate) use rusnux_tty as tty_io;
use rusnux_fs::fcntl;
use rusnux_fs::ioctl;
#[path = "kernel/bpf/syscall.rs"]
mod bpf_syscall;
#[path = "kernel/cgroup/cgroupfs.rs"]
mod cgroupfs;
#[path = "mm/runtime.rs"]
mod mmap;
#[path = "net/runtime.rs"]
mod socket;
pub(crate) use rusnux_security::selinux::hooks as selinux_hooks;
pub(crate) use rusnux_security::selinux::selinuxfs_vfs as selinuxfs;
pub(crate) use socket as af_unix;
#[path = "drivers/android/binder/security.rs"]
mod binder_security;
#[path = "security/selinux/runtime.rs"]
mod selinux_runtime;
#[path = "drivers/tty/runtime.rs"]
mod tty_runtime;

use rusnux_uapi::asm_generic::fcntl as fcntl_flags;
use rusnux_uapi::asm_generic::poll as poll_flags;
use rusnux_uapi::linux::stat as stat_flags;
