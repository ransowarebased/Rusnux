//! Architected physical and virtual timer register access.

use core::arch::asm;

/// Reads `CNTFRQ_EL0` (counter-timer frequency register in Hz).
#[inline(always)]
pub fn read_cntfrq_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTFRQ_EL0` has no side effects (assumes `CNTKCTL_EL1` allows access if at EL0).
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Reads `CNTVCT_EL0` (virtual counter value).
#[inline(always)]
pub fn read_cntvct_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTVCT_EL0` has no side effects (assumes `CNTKCTL_EL1` allows access if at EL0).
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Reads `CNTPCT_EL0` (physical counter value).
#[inline(always)]
pub fn read_cntpct_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTPCT_EL0` has no side effects (assumes `CNTKCTL_EL1` allows access if at EL0).
    unsafe { asm!("mrs {}, cntpct_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Reads `CNTV_CTL_EL0` (virtual timer control register).
#[inline(always)]
pub fn read_cntv_ctl_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTV_CTL_EL0` has no side effects (assumes EL1+ or EL0 access enabled).
    unsafe { asm!("mrs {}, cntv_ctl_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `CNTV_CTL_EL0` (virtual timer control register).
#[inline(always)]
pub fn write_cntv_ctl_el0(val: u64) {
    // SAFETY: Assumes caller runs at EL1+ (or EL0 with virtual timer access enabled).
    unsafe { asm!("msr cntv_ctl_el0, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Reads `CNTV_TVAL_EL0` (virtual timer countdown value).
#[inline(always)]
pub fn read_cntv_tval_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTV_TVAL_EL0` has no side effects (assumes EL1+ or EL0 access enabled).
    unsafe {
        asm!("mrs {}, cntv_tval_el0", out(reg) val, options(nomem, nostack, preserves_flags))
    };
    val
}

/// Writes `CNTV_TVAL_EL0` (virtual timer countdown value).
#[inline(always)]
pub fn write_cntv_tval_el0(val: u64) {
    // SAFETY: Assumes caller runs at EL1+ (or EL0 with virtual timer access enabled).
    unsafe { asm!("msr cntv_tval_el0, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Reads `CNTV_CVAL_EL0` (virtual timer compare value).
#[inline(always)]
pub fn read_cntv_cval_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTV_CVAL_EL0` has no side effects (assumes EL1+ or EL0 access enabled).
    unsafe {
        asm!("mrs {}, cntv_cval_el0", out(reg) val, options(nomem, nostack, preserves_flags))
    };
    val
}

/// Writes `CNTV_CVAL_EL0` (virtual timer compare value).
#[inline(always)]
pub fn write_cntv_cval_el0(val: u64) {
    // SAFETY: Assumes caller runs at EL1+ (or EL0 with virtual timer access enabled).
    unsafe { asm!("msr cntv_cval_el0, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Reads `CNTP_CTL_EL0` (EL1 physical timer control register).
#[inline(always)]
pub fn read_cntp_ctl_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTP_CTL_EL0` has no side effects (assumes EL1+ or EL0 access enabled).
    unsafe { asm!("mrs {}, cntp_ctl_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `CNTP_CTL_EL0` (EL1 physical timer control register).
#[inline(always)]
pub fn write_cntp_ctl_el0(val: u64) {
    // SAFETY: Assumes caller runs at EL1+ (or EL0 with physical timer access enabled).
    unsafe { asm!("msr cntp_ctl_el0, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Reads `CNTP_TVAL_EL0` (EL1 physical timer countdown value).
#[inline(always)]
pub fn read_cntp_tval_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTP_TVAL_EL0` has no side effects (assumes EL1+ or EL0 access enabled).
    unsafe {
        asm!("mrs {}, cntp_tval_el0", out(reg) val, options(nomem, nostack, preserves_flags))
    };
    val
}

/// Reads `CNTP_CVAL_EL0` (EL1 physical timer compare value).
#[inline(always)]
pub fn read_cntp_cval_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTP_CVAL_EL0` has no side effects (assumes EL1+ or EL0 access enabled).
    unsafe {
        asm!("mrs {}, cntp_cval_el0", out(reg) val, options(nomem, nostack, preserves_flags))
    };
    val
}

/// Writes `CNTP_CVAL_EL0` (EL1 physical timer compare value).
#[inline(always)]
pub fn write_cntp_cval_el0(val: u64) {
    // SAFETY: Assumes caller runs at EL1+ (or EL0 with physical timer access enabled).
    unsafe { asm!("msr cntp_cval_el0, {}", in(reg) val, options(nostack, preserves_flags)) };
}
