#![no_std]

//! Core `no_std` kernel services for `rusnux`.
//!
//! Provides physical/virtual memory management, coalescing heap allocator,
//! multi-sink ring-buffered logging, read-only FDT/DTB parser, task &
//! round-robin scheduler primitives, VFS (`devtmpfs`, `procfs`, `sysfs`),
//! ELF64 AArch64 loader/parser, console registry, and boot self-tests.

extern crate alloc;

#[path = "../include/linux/console.rs"]
pub mod console;
#[path = "../include/linux/fs.rs"]
pub mod fs;
#[path = "../include/linux/net.rs"]
pub mod net;
mod cred;
#[path = "../fs/binfmt_elf.rs"]
pub mod elf;
#[path = "../fs/binfmt_script.rs"]
mod binfmt_script;
#[path = "../drivers/base/core.rs"]
pub mod device;
#[path = "../drivers/of/fdt.rs"]
pub mod fdt;
#[path = "../drivers/of/kobj.rs"]
pub mod of_kobj;
#[path = "printk/printk.rs"]
pub mod log;
pub use rusnux_mm as mm;
#[path = "../drivers/char/random.rs"]
pub mod rng;
#[path = "../include/linux/sched.rs"]
pub mod runtime;
#[cfg(feature = "selftests")]
#[path = "../tools/testing/selftests/kernel.rs"]
pub mod selftest;
#[path = "sched/core.rs"]
pub mod task;
#[path = "../fs/vfs.rs"]
pub mod vfs;

#[path = "../arch/arm64/kernel/entry-common.rs"]
mod el0_entry;
#[path = "../arch/arm64/kernel/signal.rs"]
mod signal_frame;
#[path = "../arch/arm64/mm/user.rs"]
mod user_mm;
#[path = "sched/wait.rs"]
mod wait;

pub use el0_entry::el0_syscall;
pub use exec::prepare_init;
pub use exit::child_fault;
pub use user_mm::{UserLayout, ROOT_PT_PA};

pub use rusnux_arch_aarch64 as arch;
pub use rusnux_linux_compat as compat;

// The syscall implementations share process state inside this crate.
// Keep the public runtime API stable for the boot and board crates.
use fcntl_flags::*;
use ioctls::*;
use poll_flags::*;
use prctl::*;
use runtime::*;
use seccomp_flags::*;
use seek::*;
use socket_flags::*;
use stat_flags::*;
use termbits::*;

use mm::align_up as align_up_u64;

#[path = "../init/init_task.rs"]
mod init_task;
#[path = "../lib/kfifo.rs"]
mod kfifo;
use kfifo::ByteRing;

#[path = "../arch/arm64/include/asm/uaccess.rs"]
mod uaccess;
#[path = "../block/ioprio.rs"]
mod ioprio;
#[path = "../drivers/staging/android/ashmem_file.rs"]
mod ashmem_file;
#[path = "../drivers/android/binder/rust_binder_main.rs"]
mod binder_file;
#[path = "../drivers/tty/tty_io.rs"]
mod tty_io;
#[path = "../fs/d_path.rs"]
mod d_path;
#[path = "../fs/elf_load.rs"]
mod elf_load;
#[path = "../fs/eventfd.rs"]
mod eventfd;
#[path = "../fs/eventpoll.rs"]
mod eventpoll;
#[path = "../fs/exec.rs"]
mod exec;
#[path = "../fs/ext4/file.rs"]
mod ext4_file;
#[path = "../fs/fcntl.rs"]
mod fcntl;
#[path = "../fs/file.rs"]
mod file;
#[path = "../fs/file_table.rs"]
mod file_table;
#[path = "../fs/vfs_file.rs"]
mod vfs_file;
#[path = "../fs/ioctl.rs"]
mod ioctl;
#[path = "../fs/locks.rs"]
mod locks;
#[path = "../fs/namei.rs"]
mod namei;
#[path = "../fs/namespace.rs"]
mod namespace;
mod nsproxy;
#[path = "cgroup/cgroupfs.rs"]
mod cgroupfs;
#[path = "bpf/syscall.rs"]
mod bpf_syscall;
#[path = "../fs/proc/namespaces.rs"]
mod procns;
#[path = "../fs/open.rs"]
mod open;
#[path = "../fs/pipe.rs"]
mod pipe;
#[path = "../fs/read_write.rs"]
mod read_write;
#[path = "../fs/readdir.rs"]
mod readdir;
#[path = "../fs/select.rs"]
mod select;
#[path = "../fs/stat.rs"]
mod stat;
#[path = "../fs/statfs.rs"]
mod statfs;
#[path = "../fs/sync.rs"]
mod sync;
#[path = "../fs/utimes.rs"]
mod utimes;
#[path = "../fs/xattr.rs"]
mod xattr;
mod capability;
#[path = "../tools/testing/selftests/syscalls/runtime.rs"]
mod syscall_tests;
#[cfg(feature = "selftests")]
#[path = "../tools/testing/selftests/syscalls/selinux.rs"]
mod selinux_tests;
#[path = "../arch/arm64/kernel/sys.rs"]
mod syscalls;
#[path = "entry/syscall-common.rs"]
mod entry;
mod exec_domain;
mod exit;
mod fork;
#[path = "futex/core.rs"]
mod futex;
mod groups;
#[path = "sched/syscalls.rs"]
mod sched;
pub mod seccomp;
mod signal;
mod sys;
#[path = "time/hrtimer.rs"]
mod hrtimer;
#[path = "time/itimer.rs"]
mod itimer;
#[path = "time/posix-timers.rs"]
mod posix_timers;
#[path = "time/time.rs"]
mod time;
#[path = "trace/trace_syscalls.rs"]
mod trace;
#[path = "../mm/fadvise.rs"]
mod fadvise;
#[path = "../mm/madvise.rs"]
mod madvise;
#[path = "../mm/mlock.rs"]
mod mlock;
#[path = "../mm/mmap.rs"]
mod mmap;
#[path = "../mm/mprotect.rs"]
mod mprotect;
#[path = "../mm/mremap.rs"]
mod mremap;
#[path = "../mm/msync.rs"]
mod msync;
#[path = "../mm/readahead.rs"]
mod readahead;
#[path = "../mm/memfd.rs"]
mod memfd;
#[path = "../net/socket.rs"]
mod socket;
#[path = "../net/unix/af_unix.rs"]
mod af_unix;
#[path = "../net/netlink/af_netlink_file.rs"]
mod af_netlink;
#[path = "../net/ipv4/af_inet_file.rs"]
mod af_inet;
#[path = "../net/core/scm.rs"]
mod scm;
#[path = "../security/selinux/hooks.rs"]
mod selinux_hooks;
#[path = "../security/selinux/selinuxfs_vfs.rs"]
mod selinuxfs;
#[path = "../fs/proc/attr.rs"]
mod proc_attr;
mod ptrace;

#[path = "../include/uapi/asm-generic/fcntl.rs"]
mod fcntl_flags;
#[path = "../include/uapi/linux/stat.rs"]
mod stat_flags;
#[path = "../include/uapi/asm-generic/poll.rs"]
mod poll_flags;
#[path = "../include/uapi/asm-generic/ioctls.rs"]
mod ioctls;
#[path = "../include/uapi/asm-generic/termbits.rs"]
mod termbits;
#[path = "../include/uapi/linux/fs.rs"]
mod seek;
#[path = "../include/uapi/linux/prctl.rs"]
mod prctl;
#[path = "../include/uapi/linux/seccomp.rs"]
mod seccomp_flags;
#[path = "../include/linux/socket.rs"]
mod socket_flags;
