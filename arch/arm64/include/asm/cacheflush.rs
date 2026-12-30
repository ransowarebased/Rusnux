//! Cache geometry and explicit cache maintenance.

use crate::barrier::{dsb_sy, isb};
use core::arch::asm;

/// Reads `CTR_EL0` (Cache Type Register).
#[inline(always)]
pub fn read_ctr_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CTR_EL0` has no side effects (assumes EL1+ or `SCTLR_EL1.UCT=1`).
    unsafe { asm!("mrs {}, ctr_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Returns minimum D-cache line size in bytes (from `CTR_EL0.DminLine`).
#[inline(always)]
pub fn dcache_line_size() -> usize {
    let shift = (read_ctr_el0() >> 16) & 0x0f;
    4usize << shift
}

/// Cleans D-cache to Point of Coherency (`dc cvac`) over `[addr, addr + len)`.
pub fn clean_dcache_range(addr: usize, len: usize) {
    if len == 0 {
        return;
    }
    let line = dcache_line_size();
    let mut cur = addr & !(line - 1);
    let end = addr.saturating_add(len);
    while cur < end {
        // SAFETY: `dc cvac` cleans cache lines to PoC without discarding data;
        // assumes `[addr, addr + len)` is mapped and accessible.
        unsafe { asm!("dc cvac, {}", in(reg) cur, options(nostack, preserves_flags)) };
        cur = cur.saturating_add(line);
    }
    dsb_sy();
}

/// Invalidates D-cache to Point of Coherency (`dc ivac`) over `[addr, addr + len)`.
///
/// # Safety
/// Unclean data inside partially covered cache lines will be discarded.
pub unsafe fn inv_dcache_range(addr: usize, len: usize) {
    if len == 0 {
        return;
    }
    let line = dcache_line_size();
    let mut cur = addr & !(line - 1);
    let end = addr.saturating_add(len);
    while cur < end {
        // SAFETY: The caller has excluded concurrent access to these cache lines.
        unsafe { asm!("dc ivac, {}", in(reg) cur, options(nostack, preserves_flags)) };
        cur = cur.saturating_add(line);
    }
    dsb_sy();
}

/// Cleans and invalidates D-cache to PoC (`dc civac`) over `[addr, addr + len)`.
pub fn clean_inv_dcache_range(addr: usize, len: usize) {
    if len == 0 {
        return;
    }
    let line = dcache_line_size();
    let mut cur = addr & !(line - 1);
    let end = addr.saturating_add(len);
    while cur < end {
        // SAFETY: `dc civac` writes back dirty data before invalidating each line;
        // assumes `[addr, addr + len)` is mapped and accessible.
        unsafe { asm!("dc civac, {}", in(reg) cur, options(nostack, preserves_flags)) };
        cur = cur.saturating_add(line);
    }
    dsb_sy();
}

/// Invalidates all instruction cache entries to PoU.
#[inline(always)]
pub fn icache_inv_all() {
    // SAFETY: Assumes caller runs at EL1 or higher; `ic iallu` only invalidates I-cache entries.
    unsafe { asm!("ic iallu", options(nostack, preserves_flags)) };
    dsb_sy();
    isb();
}

/// Writes back persistent-memory range `[addr, addr + len)` to PoC.
#[inline(always)]
pub fn wb_cache_pmem(addr: usize, len: usize) {
    clean_dcache_range(addr, len);
}
