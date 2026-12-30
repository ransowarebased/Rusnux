//! Memory barriers, `pause` and `hlt` (Linux `arch/x86/include/asm/barrier.h`).

#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
use core::sync::atomic::fence;
use core::sync::atomic::{compiler_fence, Ordering};

/// Full memory barrier (`mfence` on bare-metal/UEFI x86_64).
#[inline(always)]
pub fn mb() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: `mfence` has no privilege requirement or register/stack side effects.
    unsafe {
        core::arch::asm!("mfence", options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    fence(Ordering::SeqCst);
}

/// Read memory barrier (`lfence` on bare-metal/UEFI x86_64).
#[inline(always)]
pub fn rmb() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: `lfence` has no privilege requirement or register/stack side effects.
    unsafe {
        core::arch::asm!("lfence", options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    fence(Ordering::Acquire);
}

/// Write memory barrier (`sfence` on bare-metal/UEFI x86_64).
#[inline(always)]
pub fn wmb() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: `sfence` has no privilege requirement or register/stack side effects.
    unsafe {
        core::arch::asm!("sfence", options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    fence(Ordering::Release);
}

/// Full data synchronization barrier mapped to `mfence`.
#[inline(always)]
pub fn dsb_sy() {
    mb();
}

/// Inner-shareable data synchronization barrier mapped to `mfence`.
#[inline(always)]
pub fn dsb_ish() {
    mb();
}

/// Store data synchronization barrier mapped to `sfence`.
#[inline(always)]
pub fn dsb_ishst() {
    wmb();
}

/// Full data memory barrier mapped to `mfence`.
#[inline(always)]
pub fn dmb_sy() {
    mb();
}

/// Inner-shareable data memory barrier mapped to `mfence`.
#[inline(always)]
pub fn dmb_ish() {
    mb();
}

/// Instruction synchronization barrier fallback (compiler fence on x86_64).
#[inline(always)]
pub fn isb() {
    compiler_fence(Ordering::SeqCst);
}

/// Architectural no-op.
#[inline(always)]
pub fn nop() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: `nop` has no side effects.
    unsafe {
        core::arch::asm!("nop", options(nomem, nostack, preserves_flags));
    }
}

/// Spin-wait relaxation hint (`pause` on x86_64).
#[inline(always)]
pub fn cpu_relax() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `pause` is an unprivileged x86 spin-loop hint.
    unsafe {
        core::arch::asm!("pause", options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(target_arch = "x86_64"))]
    core::hint::spin_loop();
}

/// Wait-for-event hint mapped to `pause`.
#[inline(always)]
pub fn wfe() {
    cpu_relax();
}

/// Wait-for-interrupt (`hlt` on bare-metal/UEFI x86_64; `pause` otherwise).
#[inline(always)]
pub fn wfi() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: Executes at ring 0 on bare-metal/UEFI x86_64 targets.
    unsafe {
        core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    cpu_relax();
}

/// Send-event hint (no-op on x86_64).
#[inline(always)]
pub fn sev() {}

/// Permanently parks the calling CPU (`cli; hlt` loop on bare-metal/UEFI).
#[inline(always)]
pub fn park_cpu() -> ! {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    loop {
        // SAFETY: Disables maskable interrupts and halts the ring-0 CPU forever.
        unsafe {
            core::arch::asm!("cli", "hlt", options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    loop {
        cpu_relax();
    }
}
