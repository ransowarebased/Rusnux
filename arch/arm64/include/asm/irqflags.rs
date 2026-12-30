//! Local interrupt masking and scoped DAIF restoration.

use core::arch::asm;

/// Bit definitions for the `DAIF` exception mask register.
pub mod daif {
    /// FIQ mask bit (`DAIF.F`).
    pub const F: u64 = 1 << 6;
    /// IRQ mask bit (`DAIF.I`).
    pub const I: u64 = 1 << 7;
    /// SError mask bit (`DAIF.A`).
    pub const A: u64 = 1 << 8;
    /// Debug exception mask bit (`DAIF.D`).
    pub const D: u64 = 1 << 9;
    /// Combined mask covering `D`, `A`, `I`, and `F`.
    pub const ALL: u64 = F | I | A | D;
}

/// Reads the `DAIF` interrupt mask register.
#[inline(always)]
pub fn read_daif() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1+ (or EL0 with `UMA=1`); no side effects.
    unsafe { asm!("mrs {}, daif", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes the `DAIF` interrupt mask register.
#[inline(always)]
pub fn write_daif(val: u64) {
    // SAFETY: Assumes caller runs at EL1+ (or EL0 with `UMA=1`).
    unsafe { asm!("msr daif, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Masks IRQs (`DAIF.I = 1`) and returns the previous `DAIF` value.
#[inline(always)]
pub fn disable_irq() -> u64 {
    let prev = read_daif();
    // SAFETY: `msr daifset, #0x2` masks IRQs; assumes EL1+ (or EL0 with `UMA=1`).
    unsafe { asm!("msr daifset, #0x2", options(nostack, preserves_flags)) };
    prev
}

/// Unmasks IRQs (`DAIF.I = 0`).
#[inline(always)]
pub fn enable_irq() {
    // SAFETY: `msr daifclr, #0x2` unmasks IRQs; assumes EL1+ (or EL0 with `UMA=1`).
    unsafe { asm!("msr daifclr, #0x2", options(nostack, preserves_flags)) };
}

/// Masks D, A, I, F and returns the previous `DAIF` value.
#[inline(always)]
pub fn disable_all_exceptions() -> u64 {
    let prev = read_daif();
    // SAFETY: `msr daifset, #0xf` masks D/A/I/F; assumes EL1+ (or EL0 with `UMA=1`).
    unsafe { asm!("msr daifset, #0xf", options(nostack, preserves_flags)) };
    prev
}

/// Restores a previously saved `DAIF` mask.
#[inline(always)]
pub fn restore_daif(prev: u64) {
    write_daif(prev);
}

/// Generic alias saving `DAIF` and masking local IRQs.
#[inline(always)]
pub fn save_and_disable() -> u64 {
    disable_irq()
}

/// Generic alias restoring previously saved interrupt flags.
#[inline(always)]
pub fn restore(prev: u64) {
    restore_daif(prev);
}

/// RAII guard that keeps IRQs disabled for the scope duration.
pub struct IrqGuard {
    prev_daif: u64,
}

impl IrqGuard {
    /// Masks local IRQs and returns a guard that restores `DAIF` on drop.
    #[inline(always)]
    pub fn new() -> Self {
        Self {
            prev_daif: disable_irq(),
        }
    }
}

impl Default for IrqGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for IrqGuard {
    #[inline(always)]
    fn drop(&mut self) {
        restore_daif(self.prev_daif);
    }
}

/// Executes `f` with IRQs masked, restoring the prior `DAIF` state afterward.
#[inline(always)]
pub fn with_irqs_disabled<R, F: FnOnce() -> R>(f: F) -> R {
    let _guard = IrqGuard::new();
    f()
}
