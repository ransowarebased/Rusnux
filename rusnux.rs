#![no_std]
//! Runtime integration for the Rusnux kernel. The subsystem crates own
//! reusable operations. Their runtime modules bind them to the current task.

extern crate alloc;

mod kernel;
pub use kernel::lib::*;

pub(crate) use kernel::adapters::{
    bpf_syscall, cgroupfs, memory, mm as mmap, net as socket, reset_keys,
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
    use crate::KernelSyscallRuntime;
    pub use rusnux_char::getrandom::getrandom;
    pub use rusnux_char::random::*;
    use rusnux_linux_compat::errno::Errno;

    pub(crate) fn sys_getrandom(
        _rt: &mut KernelSyscallRuntime,
        buf: usize,
        buflen: usize,
        flags: u32,
    ) -> Result<usize, Errno> {
        getrandom(buf, buflen, flags)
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

pub use fork::prepare_init;
pub use exit::child_fault;
pub use user_entry::{user_syscall, user_syscall as el0_syscall};
pub use memory::{UserLayout, ROOT_PT_PA};

// The syscall implementations share process state inside this crate.
// Keep the public runtime API stable for the boot and board crates.
use fcntl_flags::*;
use runtime::*;

use rusnux_lib::global;

pub(crate) use rusnux_drv_android::ashmem::ashmem_file;
pub(crate) use rusnux_tty as tty_io;
pub(crate) use rusnux_security::selinux::hooks as selinux_hooks;
pub(crate) use rusnux_security::selinux::selinuxfs_vfs as selinuxfs;
pub(crate) use socket as af_unix;
mod tty_runtime {
    use crate::vfs::NodeKind;
    use crate::KernelSyscallRuntime;
    use rusnux_arch::usermode;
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
    }
}

use rusnux_arch::abi::fcntl as fcntl_flags;
