//! EL1 translation lookaside buffer invalidation.

use crate::barrier::{dsb_ish, dsb_sy, isb};
use core::arch::asm;

/// Invalidates all EL1 TLB entries across the Inner Shareable domain.
#[inline(always)]
pub fn tlbi_vmalle1is() {
    // SAFETY: Assumes caller runs at EL1 or higher with valid active page tables.
    unsafe { asm!("tlbi vmalle1is", options(nostack, preserves_flags)) };
    dsb_ish();
    isb();
}

/// Invalidates all EL1 TLB entries on the local PE.
#[inline(always)]
pub fn tlbi_vmalle1() {
    // SAFETY: Assumes caller runs at EL1 or higher with valid active page tables.
    unsafe { asm!("tlbi vmalle1", options(nostack, preserves_flags)) };
    dsb_sy();
    isb();
}

/// Invalidates EL1 TLB entries for a single virtual address (all ASIDs) in IS domain.
#[inline(always)]
pub fn tlbi_vaae1is(va: usize) {
    let page = (va >> 12) as u64;
    // SAFETY: Assumes caller runs at EL1 or higher; `va >> 12` matches `tlbi vaae1is` encoding.
    unsafe { asm!("tlbi vaae1is, {}", in(reg) page, options(nostack, preserves_flags)) };
    dsb_ish();
    isb();
}

/// Generic alias flushing all EL1 TLB entries across the Inner Shareable domain.
#[inline(always)]
pub fn tlb_flush_all() {
    tlbi_vmalle1is();
}

/// Generic alias flushing EL1 TLB entries for virtual page `va`.
#[inline(always)]
pub fn tlb_flush_page(va: usize) {
    tlbi_vaae1is(va);
}
