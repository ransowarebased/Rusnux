//! Install PID 1 with the selected boot profile's initial mount namespace.

use rusnux_kernel_core::runtime::{init_boot_vfs, KernelSyscallRuntime, RUNTIME};

pub(super) fn init_task() {
    let mut rt = KernelSyscallRuntime::new();
    rt.attach_vfs(init_boot_vfs());
    *RUNTIME.lock() = Some(rt);
}
