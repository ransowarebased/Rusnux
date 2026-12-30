//! Architecture-dispatched modules compiled with `rusnux-kernel-core`.
//!
//! Dispatches `signal_frame` and `user_mm` by target architecture, mirroring
//! upstream Linux where `arch/<arch>/kernel/signal.c` and arch MM code implement
//! the common runtime hooks called by core `kernel/`. Host test harnesses keep
//! using the AArch64 ABI implementation to exercise the ARM64 syscall surface.

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "none", target_os = "uefi")
))]
#[path = "x86/kernel/signal_frame.rs"]
pub(crate) mod signal_frame;
#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "none", target_os = "uefi")
))]
#[path = "x86/mm/user_space.rs"]
pub(crate) mod user_mm;

#[cfg(not(all(
    target_arch = "x86_64",
    any(target_os = "none", target_os = "uefi")
)))]
#[path = "arm64/kernel/signal_frame.rs"]
pub(crate) mod signal_frame;
#[cfg(not(all(
    target_arch = "x86_64",
    any(target_os = "none", target_os = "uefi")
)))]
#[path = "arm64/mm/user_space.rs"]
pub(crate) mod user_mm;
