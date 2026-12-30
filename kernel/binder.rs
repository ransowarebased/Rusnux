//! Kernel runtime adapter for `rusnux-drv-android`'s Binder file driver.

use crate::device::{device_add, Device};
use crate::file_table::File;
use crate::task::{request_block, wake_binder_waiters, WaitReason, WaitRequest};
use crate::{uaccess, KernelSyscallRuntime};
use alloc::sync::Arc;
use rusnux_arch_aarch64::mmu::{MemAttr, PageFlags};
use rusnux_drv_android::binder::rust_binder_main::{self as raw, BinderHost};
use rusnux_linux_compat::errno::Errno;

pub(crate) use raw::{binder_free_arena_pages, binder_lookup_instance, open_binder, with_binder_ctx};

/// Idempotently unregisters `pid` from every global Binder instance.
pub fn binder_unregister_pid_all(pid: i32) {
    raw::binder_unregister_pid_all_with(pid, |instance_id, tid| {
        let _ = wake_binder_waiters(instance_id, tid);
    });
}

impl BinderHost for KernelSyscallRuntime {
    fn pid(&self) -> i32 {
        self.pid as i32
    }

    fn tid(&self) -> u64 {
        self.tid
    }

    fn euid(&self) -> u32 {
        self.cred.euid
    }

    fn unwind_on_exit(&self) -> bool {
        self.unwind_on_exit
    }

    fn fd_install(&mut self, file: Arc<File>, fd_flags: i32) -> Result<i32, Errno> {
        KernelSyscallRuntime::fd_install(self, file, fd_flags)
    }

    fn fget(&self, fd: i32) -> Result<Arc<File>, Errno> {
        KernelSyscallRuntime::fget(self, fd)
    }

    fn close_fd(&mut self, fd: i32) -> Result<(), Errno> {
        KernelSyscallRuntime::close_fd(self, fd).map(|_| ())
    }

    fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno> {
        uaccess::copy_from_user(src, dst)
    }

    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno> {
        uaccess::copy_to_user(dst, src)
    }

    fn zero_phys_page(&self, pa: u64) {
        crate::mmap::zero_phys_page(pa);
    }

    fn zero_phys_range(&self, pa: u64, off: usize, len: usize) {
        crate::mmap::zero_phys_range(pa, off, len);
    }

    fn copy_from_phys_page(&self, pa: u64, off: usize, dst: &mut [u8]) {
        crate::mmap::copy_from_phys_page(pa, off, dst);
    }

    fn copy_to_phys_page(&self, pa: u64, off: usize, src: &[u8]) {
        crate::mmap::copy_to_phys_page(pa, off, src);
    }

    fn binder_page_flags(&self) -> PageFlags {
        PageFlags {
            writable: false,
            executable: false,
            user: true,
            global: false,
            attr: MemAttr::NormalWb,
        }
    }

    fn map_shared_page(&self, page_va: usize, pa: usize, flags: &PageFlags) -> Result<(), Errno> {
        crate::mmap::map_shared_page_hw(crate::mmap::map_page_cb(), page_va, pa, *flags)
    }

    fn finish_shared_map(&self, executable: bool) {
        crate::mmap::finish_shared_map_hw(crate::mmap::map_page_cb(), executable);
    }

    fn publish_binder_device(&self, name: &str, major: u32, minor: u32) {
        let device = Device::virtual_device("binder", name).with_node(
            &alloc::format!("binderfs/{name}"),
            major.into(),
            minor.into(),
            0o666,
        );
        // The instance stays usable through its path even if publishing fails.
        if let Err(e) = device_add(device) {
            crate::log_warn!("binder", "{}: {:?}", name, e);
        }
    }

    fn wake_binder_waiters(&self, instance_id: u32, tid: u64) {
        let _ = wake_binder_waiters(instance_id, tid);
    }

    fn has_unmasked_pending(&self) -> bool {
        crate::signal::has_unmasked_pending(self)
    }

    fn block_on_binder(&self, instance_id: u32) {
        request_block(WaitRequest {
            reason: WaitReason::Binder { instance_id },
            deadline_ns: None,
        });
    }

    fn mac_active(&self) -> bool {
        KernelSyscallRuntime::mac_active(self)
    }

    fn target_task_sid(&self, target_pid: i32) -> u32 {
        crate::vfs::procfs::task_sid(&alloc::format!("{target_pid}"))
            .unwrap_or_else(|| self.or_kernel(0))
    }

    fn mac_binder_context_mgr(&mut self) -> Result<(), Errno> {
        KernelSyscallRuntime::mac_binder_context_mgr(self)
    }

    fn mac_binder_transaction(
        &mut self,
        target: u32,
        call: bool,
        transfer: bool,
        fds: &[i32],
    ) -> Result<(), Errno> {
        KernelSyscallRuntime::mac_binder_transaction(self, target, call, transfer, fds)
    }

    fn path_security(&mut self, path: &str, follow: bool) -> Result<Option<(u32, &'static str)>, Errno> {
        KernelSyscallRuntime::path_security(self, path, follow)
    }
}
