#![no_std]

//! Core `no_std` kernel services for `rusnux`.
//!
//! Provides physical/virtual memory management, coalescing heap allocator,
//! multi-sink ring-buffered logging, read-only FDT/DTB parser, task &
//! round-robin scheduler primitives, VFS (`devtmpfs`, `procfs`, `sysfs`),
//! ELF64 AArch64 loader/parser, console registry, and boot self-tests.

extern crate alloc;

pub use rusnux_linux::{console, kprint, kprintln};
#[path = "../include/linux/fs.rs"]
pub mod fs;
#[path = "../include/linux/net.rs"]
pub mod net;
mod cred;
pub use rusnux_fs::binfmt_elf as elf;
use rusnux_fs::binfmt_script;
pub use rusnux_drv_base as device;
pub use rusnux_of::fdt;
pub mod of_kobj {
    use alloc::string::String;
    use alloc::vec::Vec;
    pub use rusnux_of::kobj::OfKobjOps;

    struct KernelOfKobjOps;

    impl OfKobjOps for KernelOfKobjOps {
        fn driver_init(&self) {
            crate::device::driver_init();
        }
        fn add_device(
            &self,
            name: String,
            parent: String,
            bus: &'static str,
            env: Vec<String>,
        ) -> Option<String> {
            crate::device::device_add(crate::device::Device {
                name,
                parent,
                subsystem: crate::device::Subsystem::Bus(bus),
                node: None,
                env,
            })
            .ok()
        }
        fn create_blob(&self, path: &str, mode: u32, data: &'static [u8]) {
            let _ = crate::vfs::sysfs::create_blob(path, mode, data);
        }
        fn create_attr(&self, path: &str, value: &str) {
            let _ = crate::vfs::sysfs::create_attr(path, value);
        }
        fn create_link(&self, path: &str, target: &str) {
            let _ = crate::vfs::sysfs::create_link(path, target);
        }
        fn create_dt_dir(&self, path: &str, dt: crate::fdt::FdtNode<'static>) {
            let _ = crate::vfs::sysfs::create_dt_dir(path, dt);
        }
    }

    /// Publishes the firmware device tree under `/sys`. Only the first call has an effect.
    pub fn publish_firmware_tree(blob: &'static [u8]) {
        rusnux_of::kobj::publish_firmware_tree(blob, &KernelOfKobjOps);
    }
}
pub use rusnux_printk::{log_debug, log_error, log_info, log_trace, log_warn};
pub mod log {
    pub use rusnux_printk::*;
    use super::KernelSyscallRuntime;
    use rusnux_linux_compat::errno::Errno;

    pub(super) fn sys_syslog(
        _rt: &mut KernelSyscallRuntime,
        ty: i32,
        _bufp: usize,
        _len: i32,
    ) -> Result<usize, Errno> {
        if ty == 10 {
            return Ok(LOG_RING_SIZE);
        }
        Ok(0)
    }
}
pub use rusnux_mm as mm;
pub mod rng {
    pub use rusnux_char::random::*;
    use super::{uaccess, KernelSyscallRuntime};
    use rusnux_linux_compat::errno::Errno;

    pub(super) fn sys_getrandom(
        _rt: &mut KernelSyscallRuntime,
        buf: usize,
        buflen: usize,
        _flags: u32,
    ) -> Result<usize, Errno> {
        if buf == 0 && buflen > 0 {
            return Err(Errno::EFAULT);
        }
        if buflen == 0 {
            return Ok(0);
        }
        uaccess::validate_user_range(buf, buflen, true)?;
        let mut chunk = [0u8; 256];
        let mut total = 0usize;
        while total < buflen {
            let take = (buflen - total).min(chunk.len());
            fill_random(&mut chunk[..take]);
            uaccess::copy_to_user(buf + total, &chunk[..take])?;
            total += take;
        }
        Ok(buflen)
    }
}
#[path = "../include/linux/sched.rs"]
pub mod runtime;
#[cfg(feature = "selftests")]
#[path = "../tools/testing/selftests/kernel.rs"]
pub mod selftest;
#[path = "sched/core.rs"]
pub mod task;
pub mod vfs {
    pub use rusnux_drv_base::devtmpfs::{self, DevTmpFs};
    pub use rusnux_fs::vfs::*;
    #[path = "../../fs/proc/base.rs"]
    pub mod procfs;
    pub use procfs::ProcFs;
}

#[path = "../arch/arm64/kernel/entry-common.rs"]
mod el0_entry;
#[path = "../arch/arm64/kernel/signal.rs"]
mod signal_frame;
#[path = "../arch/arm64/mm/user.rs"]
mod user_mm;
#[path = "sched/wait.rs"]
mod wait;

pub mod platform_ops;
pub mod reboot;
#[path = "time/tick-common.rs"]
pub mod tick;
pub mod watchdog;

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
use rusnux_lib::global;
use rusnux_lib::kfifo::ByteRing;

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

use rusnux_linux::socket as socket_flags;
use rusnux_uapi::asm_generic::fcntl as fcntl_flags;
use rusnux_uapi::asm_generic::ioctls;
use rusnux_uapi::asm_generic::poll as poll_flags;
use rusnux_uapi::asm_generic::termbits;
use rusnux_uapi::linux::fs as seek;
use rusnux_uapi::linux::prctl;
use rusnux_uapi::linux::seccomp as seccomp_flags;
use rusnux_uapi::linux::stat as stat_flags;
