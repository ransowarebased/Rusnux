#![no_std]
//! Runtime integration for the Rusnux kernel. The subsystem crates own
//! reusable operations. Their runtime modules bind them to the current task.

extern crate alloc;

#[path = "kernel/lib.rs"]
mod api;
pub use api::*;

#[path = "arch/runtime.rs"]
mod arch_runtime;
#[path = "kernel/cred.rs"]
mod cred;
#[path = "fs/ext4/runtime.rs"]
mod ext4_runtime;
#[path = "kernel/printk/syslog.rs"]
pub mod log;
#[path = "drivers/of/runtime.rs"]
pub mod of_kobj;
#[path = "drivers/char/getrandom.rs"]
pub mod rng;
#[path = "kernel/runtime.rs"]
pub mod runtime;
#[cfg(feature = "selftests")]
#[path = "kernel/selftest.rs"]
pub mod selftest;
#[path = "kernel/sched/core.rs"]
pub mod task;
#[path = "kernel/entry/user.rs"]
mod user_entry;
use arch_runtime::{signal_frame, user_mm};
#[path = "kernel/sched/wait.rs"]
mod wait;

#[path = "kernel/platform_ops.rs"]
pub mod platform_ops;
#[path = "drivers/input/misc/reset_keys.rs"]
mod reset_keys;
#[path = "kernel/reboot.rs"]
pub mod reboot;
#[path = "kernel/time/tick-common.rs"]
pub mod tick;
#[path = "kernel/watchdog.rs"]
pub mod watchdog;

pub use exec::prepare_init;
pub use exit::child_fault;
pub use user_entry::{user_syscall, user_syscall as el0_syscall};
pub use user_mm::{UserLayout, ROOT_PT_PA};

// The syscall implementations share process state inside this crate.
// Keep the public runtime API stable for the boot and board crates.
use fcntl_flags::*;
use poll_flags::*;
use prctl::*;
use runtime::*;
use seccomp_flags::*;
use stat_flags::*;

use rusnux_lib::global;

#[path = "lib/usercopy.rs"]
mod uaccess;
pub(crate) use rusnux_drv_android::ashmem::ashmem_file;
pub(crate) use rusnux_fs::ext4_file;
#[path = "fs/runtime/char_dev.rs"]
mod char_dev;
pub(crate) use rusnux_tty as tty_io;
#[path = "fs/runtime/d_path.rs"]
mod d_path;
#[path = "fs/runtime/elf_load.rs"]
mod elf_load;
#[path = "fs/runtime/eventfd.rs"]
mod eventfd;
#[path = "fs/runtime/eventpoll.rs"]
mod eventpoll;
#[path = "fs/runtime/exec.rs"]
mod exec;
#[path = "fs/runtime/file_table.rs"]
mod file_table;
#[path = "fs/runtime/proc_attr.rs"]
mod proc_attr;
#[path = "fs/runtime/procns.rs"]
mod procns;
use rusnux_fs::fcntl;
#[path = "fs/runtime/file.rs"]
mod file;
#[path = "fs/runtime/vfs_file.rs"]
mod vfs_file;
use rusnux_fs::ioctl;
#[path = "kernel/bpf/syscall.rs"]
mod bpf_syscall;
#[path = "kernel/capability.rs"]
mod capability;
#[path = "kernel/cgroup/cgroupfs.rs"]
mod cgroupfs;
#[path = "kernel/entry/syscall-common.rs"]
mod entry;
#[path = "kernel/exec_domain.rs"]
mod exec_domain;
#[path = "kernel/exit.rs"]
mod exit;
#[path = "kernel/fork.rs"]
mod fork;
#[path = "kernel/futex/core.rs"]
mod futex;
#[path = "kernel/groups.rs"]
mod groups;
#[path = "kernel/time/hrtimer.rs"]
mod hrtimer;
#[path = "kernel/time/itimer.rs"]
mod itimer;
#[path = "mm/runtime.rs"]
mod mmap;
#[path = "fs/runtime/namei.rs"]
mod namei;
#[path = "fs/runtime/namespace.rs"]
mod namespace;
#[path = "kernel/nsproxy.rs"]
mod nsproxy;
#[path = "fs/runtime/open.rs"]
mod open;
#[path = "fs/runtime/pipe.rs"]
mod pipe;
#[path = "kernel/time/posix-timers.rs"]
mod posix_timers;
#[path = "fs/runtime/read_write.rs"]
mod read_write;
#[path = "fs/runtime/readdir.rs"]
mod readdir;
#[path = "kernel/sched/syscalls.rs"]
mod sched;
#[path = "kernel/seccomp.rs"]
pub mod seccomp;
#[path = "fs/runtime/select.rs"]
mod select;
#[path = "kernel/signal.rs"]
mod signal;
#[path = "net/runtime.rs"]
mod socket;
#[path = "fs/runtime/stat.rs"]
mod stat;
#[path = "fs/runtime/statfs.rs"]
mod statfs;
#[path = "kernel/sys.rs"]
mod sys;
#[path = "kernel/syscalls.rs"]
mod syscalls;
#[path = "kernel/time/time.rs"]
mod time;
#[path = "kernel/trace/trace_syscalls.rs"]
mod trace;
#[path = "fs/runtime/utimes.rs"]
mod utimes;
#[path = "fs/runtime/xattr.rs"]
mod xattr;
pub(crate) use rusnux_security::selinux::hooks as selinux_hooks;
pub(crate) use rusnux_security::selinux::selinuxfs_vfs as selinuxfs;
pub(crate) use socket as af_unix;
#[path = "drivers/android/binder/security.rs"]
mod binder_security;
#[path = "kernel/ptrace.rs"]
mod ptrace;
#[path = "security/selinux/runtime.rs"]
mod selinux_runtime;
#[path = "drivers/tty/runtime.rs"]
mod tty_runtime;

use rusnux_uapi::asm_generic::fcntl as fcntl_flags;
use rusnux_uapi::asm_generic::poll as poll_flags;
use rusnux_uapi::linux::prctl;
use rusnux_uapi::linux::seccomp as seccomp_flags;
use rusnux_uapi::linux::stat as stat_flags;
