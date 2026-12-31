//! Address checks against the live translation tables (Linux `arch/arm64/mm/fault.c`).

use core::arch::asm;

use crate::irqflags::{disable_all_exceptions, restore_daif};
use crate::mmu::{pte_flags_in, TranslationTable, DESC_ADDR_MASK};
use crate::{barrier, sysreg};

/// Translates an active user-mode virtual address to a physical address via `AT S1E0R`.
///
/// Returns `None` if user mode is inactive or the translation faults (`PAR_EL1.F == 1`).
#[inline]
pub fn translate_user_pa(va: usize) -> Option<u64> {
    if !crate::usermode::is_user_mode_active() {
        return None;
    }
    let prev = disable_all_exceptions();
    let par: u64;
    // SAFETY: `AT S1E0R` performs a hardware address-translation lookup without
    // faulting on unmapped `va` (recording fault status in `PAR_EL1.F`). `DAIF`
    // is masked until `PAR_EL1` is read so no exception can clobber it.
    unsafe {
        asm!("at s1e0r, {}", in(reg) va as u64, options(nostack, preserves_flags));
        barrier::isb();
        asm!("mrs {}, par_el1", out(reg) par, options(nomem, nostack, preserves_flags));
    }
    restore_daif(prev);
    if (par & 1) == 0 {
        Some((par & 0x0000_FFFF_FFFF_F000) | ((va as u64) & 0x0FFF))
    } else {
        None
    }
}

/// Checks whether user-space virtual page `va` is mapped for read (`write = false`)
/// or write (`write = true`) access under the active EL0 translation tables.
#[inline]
pub fn user_page_ok(va: usize, write: bool) -> bool {
    if write {
        at_s1e0w_ok(va)
    } else {
        at_s1e0r_ok(va)
    }
}

/// Checks via Stage-1 EL0 read translation (`AT S1E0R`) whether `va` is mapped
/// readable from EL0 under the active `TTBR0_EL1` / `TCR_EL1` regime.
///
/// Masks `DAIF` around the instruction and `PAR_EL1` read so an asynchronous
/// exception cannot clobber `PAR_EL1` mid-check. Assumes execution at EL1 or higher.
#[inline]
pub fn at_s1e0r_ok(va: usize) -> bool {
    let prev = disable_all_exceptions();
    let par: u64;
    // SAFETY: `AT S1E0R` performs a hardware address-translation lookup without
    // faulting on unmapped `va` (recording fault status in `PAR_EL1.F`). Assumes
    // caller executes at EL1 or higher; `DAIF` is masked until `PAR_EL1` is read.
    unsafe {
        asm!("at s1e0r, {}", in(reg) va as u64, options(nostack, preserves_flags));
        barrier::isb();
        asm!("mrs {}, par_el1", out(reg) par, options(nomem, nostack, preserves_flags));
    }
    restore_daif(prev);
    (par & 1) == 0
}

/// Checks via Stage-1 EL0 write translation (`AT S1E0W`) whether `va` is mapped
/// writable from EL0 under the active `TTBR0_EL1` / `TCR_EL1` regime.
///
/// Masks `DAIF` around the instruction and `PAR_EL1` read so an asynchronous
/// exception cannot clobber `PAR_EL1` mid-check. Assumes execution at EL1 or higher.
#[inline]
pub fn at_s1e0w_ok(va: usize) -> bool {
    let prev = disable_all_exceptions();
    let par: u64;
    // SAFETY: `AT S1E0W` performs a hardware address-translation lookup without
    // faulting on unmapped `va` (recording fault status in `PAR_EL1.F`). Assumes
    // caller executes at EL1 or higher; `DAIF` is masked until `PAR_EL1` is read.
    unsafe {
        asm!("at s1e0w, {}", in(reg) va as u64, options(nostack, preserves_flags));
        barrier::isb();
        asm!("mrs {}, par_el1", out(reg) par, options(nomem, nostack, preserves_flags));
    }
    restore_daif(prev);
    (par & 1) == 0
}

/// Walks the live `TTBR0_EL1` tables and returns the `(present, writable,
/// executable)` rights of EL1 on `va`, or `None` if it is unmapped or the MMU
/// is off.
///
/// Intended for hardware W^X self-verification at boot.
pub fn current_pte_flags(va: usize) -> Option<(bool, bool, bool)> {
    if !super::proc::is_mmu_enabled() {
        return None;
    }
    let root = (sysreg::read_ttbr0_el1() & DESC_ADDR_MASK) as usize as *const TranslationTable;
    // SAFETY: The live tables sit in identity-mapped RAM.
    unsafe { pte_flags_in(root, va) }
}
