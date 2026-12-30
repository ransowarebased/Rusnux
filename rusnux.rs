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
pub mod log {
    use crate::KernelSyscallRuntime;
    use rusnux_linux_compat::errno::Errno;
    pub use rusnux_printk::*;

    pub(crate) fn sys_syslog(
        _rt: &mut KernelSyscallRuntime,
        ty: i32,
        bufp: usize,
        len: i32,
    ) -> Result<usize, Errno> {
        Ok(rusnux_printk::syslog::syslog(ty, bufp, len))
    }
}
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
pub mod rng {
    use crate::{uaccess, KernelSyscallRuntime};
    pub use rusnux_char::getrandom::{getrandom, GetRandomUsercopy};
    pub use rusnux_char::random::*;
    use rusnux_linux_compat::errno::Errno;

    impl GetRandomUsercopy for KernelSyscallRuntime {
        type Error = Errno;

        fn fault_error() -> Errno {
            Errno::EFAULT
        }

        fn validate_user_write(&self, addr: usize, len: usize) -> Result<(), Errno> {
            uaccess::validate_user_range(addr, len, true)
        }

        fn copy_to_user(&self, addr: usize, src: &[u8]) -> Result<(), Errno> {
            uaccess::copy_to_user(addr, src)
        }
    }

    pub(crate) fn sys_getrandom(
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        buflen: usize,
        flags: u32,
    ) -> Result<usize, Errno> {
        getrandom(rt, buf, buflen, flags)
    }
}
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
mod binder_security {
    use crate::{selinux_hooks as hooks, KernelSyscallRuntime};
    use rusnux_drv_android::binder::rust_binder_main::BinderSecurity;
    use rusnux_linux_compat::errno::Errno;

    impl BinderSecurity for KernelSyscallRuntime {
        fn mac_binder_context_mgr(&mut self) -> Result<(), Errno> {
            hooks::mac_binder_context_mgr(self)
        }
        fn mac_binder_transaction(
            &mut self,
            target: u32,
            call: bool,
            transfer: bool,
            fds: &[i32],
        ) -> Result<(), Errno> {
            hooks::mac_binder_transaction(self, target, call, transfer, fds)
        }
    }
}
#[path = "security/selinux/runtime.rs"]
mod selinux_runtime;
mod tty_runtime {
    use crate::vfs::NodeKind;
    use crate::{uaccess, KernelSyscallRuntime};
    use rusnux_arch::usermode;
    use rusnux_linux_compat::errno::Errno;
    use rusnux_linux_compat::types::Stat;
    use rusnux_tty::TtyHost;

    impl TtyHost for KernelSyscallRuntime {
        fn user_mode_active(&self) -> bool {
            usermode::is_user_mode_active()
        }

        fn session_id(&self) -> u64 {
            self.signal.lock().sid
        }

        fn vfs_node_rdev(&self, path: &str) -> Option<(NodeKind, u64)> {
            self.vfs
                .as_ref()
                .and_then(|vfs| vfs.stat(path).ok())
                .map(|st| (st.kind, st.rdev))
        }

        fn tty_stat(&self, fd: i32, stat: &mut Stat) {
            if let Some(vst) = self.vfs.as_ref().and_then(|v| v.stat("/dev/console").ok()) {
                stat.st_ino = vst.ino;
                stat.st_mode = 0o020_000 | (vst.mode & 0o7777);
                stat.st_rdev = vst.rdev;
            } else {
                stat.st_ino = (fd + 1) as u64;
                stat.st_mode = 0o020_666; // S_IFCHR | 0666
                stat.st_rdev = 0x0501; // /dev/console (5, 1)
            }
        }

        fn read_user_bytes(&self, addr: usize, dst: &mut [u8]) -> Result<(), Errno> {
            uaccess::copy_from_user(addr, dst)
        }

        fn write_user_bytes(&self, addr: usize, src: &[u8]) -> Result<(), Errno> {
            uaccess::copy_to_user(addr, src)
        }

        fn read_to_user(
            &mut self,
            buf: usize,
            count: usize,
            one_shot: bool,
            mut fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
        ) -> Result<usize, Errno> {
            crate::read_write::read_to_user(buf, count, one_shot, |chunk| fill(self, chunk))
        }

        fn write_from_user(
            &mut self,
            buf: usize,
            count: usize,
            mut sink: impl FnMut(&mut Self, &[u8]) -> Result<usize, Errno>,
        ) -> Result<usize, Errno> {
            crate::read_write::write_from_user(buf, count, |chunk| sink(self, chunk))
        }
    }
}

use rusnux_uapi::asm_generic::fcntl as fcntl_flags;
use rusnux_uapi::asm_generic::poll as poll_flags;
use rusnux_uapi::linux::stat as stat_flags;
