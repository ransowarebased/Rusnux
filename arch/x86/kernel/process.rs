//! Idle, parking and breakpoint (Linux `arch/x86/kernel/process.c`).

/// Idles the CPU until the next interrupt (`hlt`).
#[inline]
pub fn idle_cpu() {
    crate::barrier::wfi();
}

/// Parks the CPU indefinitely (`cli; hlt`).
#[inline]
pub fn park_cpu() -> ! {
    crate::barrier::park_cpu()
}

/// Emits an `int3` breakpoint trap on bare-metal/UEFI x86_64.
#[inline]
pub fn debug_break() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: Intentional software breakpoint trap.
    unsafe {
        core::arch::asm!("int3", options(nomem, nostack));
    }
}
