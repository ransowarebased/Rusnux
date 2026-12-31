//! Interrupt flag (`RFLAGS.IF`) helpers (Linux `arch/x86/include/asm/irqflags.h`).

pub use rusnux_asm_generic::irqflags::daif;

const RFLAGS_IF: u64 = 1 << 9;

/// Reads current `RFLAGS` (returns `0` on host builds).
#[inline(always)]
pub fn read_daif() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let flags: u64;
        // SAFETY: Reading `RFLAGS` has no side effects.
        unsafe {
            core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags));
        }
        flags
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    0
}

/// Writes `RFLAGS.IF` based on `val` (no-op on host builds).
///
/// Expects a raw `RFLAGS` snapshot from [`read_daif`] or [`disable_irq`]
/// where `IF` is bit 9 (`1 << 9`); do not pass AArch64 [`daif`] mask bits.
#[inline(always)]
pub fn write_daif(val: u64) {
    if (val & RFLAGS_IF) != 0 {
        enable_irq();
    } else {
        let _ = disable_irq();
    }
}

/// Returns `true` when local maskable interrupts are disabled (`RFLAGS.IF == 0`).
///
/// Always returns `true` on host builds (where [`read_daif`] returns `0`).
#[inline(always)]
pub fn irqs_disabled() -> bool {
    (read_daif() & RFLAGS_IF) == 0
}

/// Executes `cli` and returns the prior `RFLAGS` value.
#[inline(always)]
pub fn disable_irq() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let flags = read_daif();
        // SAFETY: Runs at ring 0 on bare-metal/UEFI x86_64 targets.
        unsafe {
            core::arch::asm!("cli", options(nostack));
        }
        flags
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    0
}

/// Executes `sti` on bare-metal/UEFI x86_64.
#[inline(always)]
pub fn enable_irq() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: Runs at ring 0 on bare-metal/UEFI x86_64 targets.
    unsafe {
        core::arch::asm!("sti", options(nostack));
    }
}

/// Halts until the next interrupt, with interrupts enabled only meanwhile. An
/// interrupt already pending ends the halt at once. No-op on host builds.
#[inline(always)]
pub(crate) fn safe_halt() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: Runs at ring 0. `sti` takes effect after the next instruction, so
    // no interrupt can be handled before `hlt` and leave the CPU halted.
    unsafe {
        core::arch::asm!("sti", "hlt", "cli", options(nostack));
    }
}

/// Masks local maskable interrupts and returns previous `RFLAGS`.
#[inline(always)]
pub fn disable_all_exceptions() -> u64 {
    disable_irq()
}

/// Restores `RFLAGS.IF` from a saved `RFLAGS` snapshot.
#[inline(always)]
pub fn restore_daif(prev: u64) {
    write_daif(prev);
}

/// Generic alias for [`disable_irq`].
#[inline(always)]
pub fn save_and_disable() -> u64 {
    disable_irq()
}

/// Generic alias for [`restore_daif`].
#[inline(always)]
pub fn restore(prev: u64) {
    restore_daif(prev);
}

/// RAII guard keeping `RFLAGS.IF` cleared for its scope.
pub struct IrqGuard {
    prev: u64,
}

impl IrqGuard {
    /// Clears `IF` and returns a guard that restores prior state on drop.
    #[inline(always)]
    pub fn new() -> Self {
        Self {
            prev: disable_irq(),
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
        restore_daif(self.prev);
    }
}

/// Runs `f` with local interrupts disabled.
#[inline(always)]
pub fn with_irqs_disabled<R, F: FnOnce() -> R>(f: F) -> R {
    let _guard = IrqGuard::new();
    f()
}
