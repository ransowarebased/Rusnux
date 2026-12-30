//! x86-64 signal frame dispatch for `rusnux-kernel-core`.
//!
//! Full x86-64 `rt_sigframe` delivery into `rusnux-kernel-core` is not wired
//! yet (the standalone UEFI boot image still uses `arch/x86/kernel/signal.rs`).
//! Keeping this arch-specific implementation separate from `arch/arm64/` lets
//! `arch/runtime.rs` dispatch by architecture without pulling AArch64 ABI code
//! into x86-64 core builds.

use crate::runtime::KernelSyscallRuntime;
use rusnux_arch::exceptions::TrapFrame;
use rusnux_linux_compat::errno::Errno;

pub(crate) fn setup_rt_frame(
    _rt: &mut KernelSyscallRuntime,
    _frame: &mut TrapFrame,
    _sig: u32,
    _handler: usize,
    _restorer: usize,
    _mask: u64,
) -> bool {
    false
}

pub(crate) fn rt_sigreturn(
    _rt: &mut KernelSyscallRuntime,
    _frame: &mut TrapFrame,
) -> Result<isize, Errno> {
    Err(Errno::ENOSYS)
}
