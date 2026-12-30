//! Binder security adapter for the kernel syscall runtime.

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
