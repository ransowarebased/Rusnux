//! ARM64 memory barriers, event and wait instructions.

use core::arch::asm;

/// Full-system Data Synchronization Barrier (`dsb sy`).
#[inline(always)]
pub fn dsb_sy() {
    // SAFETY: Architectural barrier instruction; no register or stack side effects.
    unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
}

/// Inner-Shareable Data Synchronization Barrier (`dsb ish`).
#[inline(always)]
pub fn dsb_ish() {
    // SAFETY: Architectural barrier instruction; no register or stack side effects.
    unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
}

/// Inner-Shareable store-only Data Synchronization Barrier (`dsb ishst`).
#[inline(always)]
pub fn dsb_ishst() {
    // SAFETY: Architectural barrier instruction; no register or stack side effects.
    unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) };
}

/// Full-system Data Memory Barrier (`dmb sy`).
#[inline(always)]
pub fn dmb_sy() {
    // SAFETY: Architectural barrier instruction; no register or stack side effects.
    unsafe { asm!("dmb sy", options(nostack, preserves_flags)) };
}

/// Inner-Shareable Data Memory Barrier (`dmb ish`).
#[inline(always)]
pub fn dmb_ish() {
    // SAFETY: Architectural barrier instruction; no register or stack side effects.
    unsafe { asm!("dmb ish", options(nostack, preserves_flags)) };
}

/// Instruction Synchronization Barrier (`isb`).
#[inline(always)]
pub fn isb() {
    // SAFETY: Architectural pipeline flush barrier; no register or stack side effects.
    unsafe { asm!("isb", options(nostack, preserves_flags)) };
}

/// Architectural no-op instruction (`nop`).
#[inline(always)]
pub fn nop() {
    // SAFETY: `nop` has no architectural side effects.
    unsafe { asm!("nop", options(nomem, nostack, preserves_flags)) };
}

/// Wait For Event low-power hint (`wfe`).
#[inline(always)]
pub fn wfe() {
    // SAFETY: `wfe` is an architectural wait hint with no memory or flag side effects.
    unsafe { asm!("wfe", options(nomem, nostack, preserves_flags)) };
}

/// Wait For Interrupt low-power hint (`wfi`).
#[inline(always)]
pub fn wfi() {
    // SAFETY: `wfi` is an architectural wait hint (traps only if disabled at EL0).
    unsafe { asm!("wfi", options(nomem, nostack, preserves_flags)) };
}

/// Low-power infinite parking loop for secondary or halted CPUs.
#[inline(always)]
pub fn park_cpu() -> ! {
    loop {
        wfe();
    }
}

/// Send Event wake-up hint (`sev`).
#[inline(always)]
pub fn sev() {
    // SAFETY: `sev` signals the PE event register with no memory or flag side effects.
    unsafe { asm!("sev", options(nomem, nostack, preserves_flags)) };
}

/// Full memory barrier (`dsb sy`).
#[inline(always)]
pub fn mb() {
    dsb_sy();
}

/// Read memory barrier (`dsb sy`).
#[inline(always)]
pub fn rmb() {
    dsb_sy();
}

/// Write memory barrier (`dsb sy`).
#[inline(always)]
pub fn wmb() {
    dsb_sy();
}

/// Spin-loop relaxation hint (`yield`).
#[inline(always)]
pub fn cpu_relax() {
    core::hint::spin_loop();
}
