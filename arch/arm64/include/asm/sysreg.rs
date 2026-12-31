//! ARM64 exception level, feature, translation and control registers.

use crate::barrier::isb;
use core::arch::asm;

/// Returns the current Exception Level (`0`..=`3`).
#[inline(always)]
pub fn current_el() -> u8 {
    let val: u64;
    // SAFETY: `CurrentEL` is readable at EL1–EL3 (traps at EL0); `nomem`/`nostack`/`preserves_flags`.
    unsafe { asm!("mrs {}, CurrentEL", out(reg) val, options(nomem, nostack, preserves_flags)) };
    ((val >> 2) & 0x3) as u8
}

// ---------------------------------------------------------------------------
// Feature ID registers
// ---------------------------------------------------------------------------

/// Reads `ID_AA64MMFR0_EL1`.
#[inline(always)]
pub fn read_id_aa64mmfr0_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `ID_AA64MMFR0_EL1` has no side effects.
    unsafe {
        asm!("mrs {}, id_aa64mmfr0_el1", out(reg) val, options(nomem, nostack, preserves_flags))
    };
    val
}

/// Decodes physical address range width in bits from `ID_AA64MMFR0_EL1.PARange`.
#[inline(always)]
pub const fn pa_range_bits(mmfr0: u64) -> u8 {
    match mmfr0 & 0x0f {
        0b0000 => 32,
        0b0001 => 36,
        0b0011 => 42,
        0b0100 => 44,
        0b0101 => 48,
        0b0110 => 52,
        // `0b0010` and reserved encodings default to 40-bit PA.
        _ => 40,
    }
}

/// Encodes `TCR_EL1.IPS` field for a given physical address width.
#[inline(always)]
pub const fn ips_from_pa_bits(pa_bits: u8) -> u64 {
    match pa_bits {
        32 => 0b000,
        36 => 0b001,
        42 => 0b011,
        44 => 0b100,
        48 => 0b101,
        52 => 0b110,
        // 40-bit PA and unrecognized widths encode `IPS = 0b010`.
        _ => 0b010,
    }
}

/// Reads `ID_AA64PFR0_EL1`.
#[inline(always)]
pub fn read_id_aa64pfr0_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `ID_AA64PFR0_EL1` has no side effects.
    unsafe {
        asm!("mrs {}, id_aa64pfr0_el1", out(reg) val, options(nomem, nostack, preserves_flags))
    };
    val
}

// ---------------------------------------------------------------------------
// Control & translation registers
// ---------------------------------------------------------------------------

/// Bit definitions for `SCTLR_EL1` / `SCTLR_EL2`.
pub mod sctlr {
    /// MMU enable bit (`SCTLR.M`).
    pub const M: u64 = 1 << 0;
    /// Data alignment check enable bit (`SCTLR.A`).
    pub const A: u64 = 1 << 1;
    /// Data/unified cacheability enable bit (`SCTLR.C`).
    pub const C: u64 = 1 << 2;
    /// Stack pointer alignment check enable bit (`SCTLR.SA`).
    pub const SA: u64 = 1 << 3;
    /// Instruction cacheability enable bit (`SCTLR.I`).
    pub const I: u64 = 1 << 12;
    /// Write permission implies Execute-Never bit (`SCTLR.WXN`).
    pub const WXN: u64 = 1 << 19;
    /// EL0 cache maintenance instruction access bit (`SCTLR_EL1.UCI`).
    pub const UCI: u64 = 1 << 26;
    /// EL0 `CTR_EL0` read access bit (`SCTLR_EL1.UCT`).
    pub const UCT: u64 = 1 << 15;
}

/// Bit definitions for `HCR_EL2` (Hypervisor Configuration Register).
pub mod hcr {
    /// Stage-2 translation enable bit (`HCR_EL2.VM`).
    pub const VM: u64 = 1 << 0;
    /// Physical FIQ routing to EL2 bit (`HCR_EL2.FMO`).
    pub const FMO: u64 = 1 << 3;
    /// Physical IRQ routing to EL2 bit (`HCR_EL2.IMO`).
    pub const IMO: u64 = 1 << 4;
    /// Physical SError routing to EL2 bit (`HCR_EL2.AMO`).
    pub const AMO: u64 = 1 << 5;
    /// Execution state control: `1` selects AArch64 for EL1 (`HCR_EL2.RW`).
    pub const RW: u64 = 1 << 31;
}

/// Reads `SCTLR_EL1` (System Control Register EL1).
#[inline(always)]
pub fn read_sctlr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `SCTLR_EL1` has no side effects.
    unsafe { asm!("mrs {}, sctlr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `SCTLR_EL1` and issues an `isb`.
///
/// # Safety
/// Modifying `SCTLR_EL1` changes MMU, cache, and alignment behavior immediately.
/// Caller must run at EL1 or higher.
#[inline(always)]
pub unsafe fn write_sctlr_el1(val: u64) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr sctlr_el1, {}", in(reg) val, options(nostack, preserves_flags)) };
    isb();
}

/// Reads `SCTLR_EL2` (System Control Register EL2).
#[inline(always)]
pub fn read_sctlr_el2() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL2 or higher; reading `SCTLR_EL2` has no side effects.
    unsafe { asm!("mrs {}, sctlr_el2", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `SCTLR_EL2` and issues an `isb`.
///
/// # Safety
/// Must only be called at EL2 (or EL3).
#[inline(always)]
pub unsafe fn write_sctlr_el2(val: u64) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr sctlr_el2, {}", in(reg) val, options(nostack, preserves_flags)) };
    isb();
}

/// Reads `HCR_EL2` (Hypervisor Configuration Register).
#[inline(always)]
pub fn read_hcr_el2() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL2 or higher; reading `HCR_EL2` has no side effects.
    unsafe { asm!("mrs {}, hcr_el2", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `HCR_EL2` and issues an `isb`.
///
/// # Safety
/// Must only be called at EL2 (or EL3).
#[inline(always)]
pub unsafe fn write_hcr_el2(val: u64) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr hcr_el2, {}", in(reg) val, options(nostack, preserves_flags)) };
    isb();
}

/// Reads `VBAR_EL1` (Vector Base Address Register EL1).
#[inline(always)]
pub fn read_vbar_el1() -> usize {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `VBAR_EL1` has no side effects.
    unsafe { asm!("mrs {}, vbar_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val as usize
}

/// Writes `VBAR_EL1` and issues an `isb`.
///
/// # Safety
/// `addr` must be 2 KiB aligned and point to a valid exception vector table.
/// Caller must run at EL1 or higher.
#[inline(always)]
pub unsafe fn write_vbar_el1(addr: usize) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr vbar_el1, {}", in(reg) addr as u64, options(nostack, preserves_flags)) };
    isb();
}

/// Reads `VBAR_EL2` (Vector Base Address Register EL2).
#[inline(always)]
pub fn read_vbar_el2() -> usize {
    let val: u64;
    // SAFETY: Assumes caller runs at EL2 or higher; reading `VBAR_EL2` has no side effects.
    unsafe { asm!("mrs {}, vbar_el2", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val as usize
}

/// Writes `VBAR_EL2` and issues an `isb`.
///
/// # Safety
/// Must only be called at EL2 (or EL3); `addr` must be 2 KiB aligned and point
/// to a valid exception vector table.
#[inline(always)]
pub unsafe fn write_vbar_el2(addr: usize) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr vbar_el2, {}", in(reg) addr as u64, options(nostack, preserves_flags)) };
    isb();
}

/// Reads `TTBR0_EL1` (Translation Table Base Register 0).
#[inline(always)]
pub fn read_ttbr0_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `TTBR0_EL1` has no side effects.
    unsafe { asm!("mrs {}, ttbr0_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `TTBR0_EL1`.
///
/// # Safety
/// `val` must hold a valid physical address of a 4 KiB-aligned page table (plus optional ASID).
/// Caller must run at EL1 or higher.
#[inline(always)]
pub unsafe fn write_ttbr0_el1(val: u64) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr ttbr0_el1, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Reads `TTBR1_EL1` (Translation Table Base Register 1).
#[inline(always)]
pub fn read_ttbr1_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `TTBR1_EL1` has no side effects.
    unsafe { asm!("mrs {}, ttbr1_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `TTBR1_EL1`.
///
/// # Safety
/// `val` must hold a valid physical address of a 4 KiB-aligned page table (plus optional ASID).
/// Caller must run at EL1 or higher.
#[inline(always)]
pub unsafe fn write_ttbr1_el1(val: u64) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr ttbr1_el1, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Reads `TCR_EL1` (Translation Control Register EL1).
#[inline(always)]
pub fn read_tcr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `TCR_EL1` has no side effects.
    unsafe { asm!("mrs {}, tcr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `TCR_EL1`.
///
/// # Safety
/// Incorrect `TCR_EL1` values break virtual address translation. Caller must run at EL1 or higher.
#[inline(always)]
pub unsafe fn write_tcr_el1(val: u64) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr tcr_el1, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Reads `MAIR_EL1` (Memory Attribute Indirection Register EL1).
#[inline(always)]
pub fn read_mair_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `MAIR_EL1` has no side effects.
    unsafe { asm!("mrs {}, mair_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `MAIR_EL1`.
///
/// # Safety
/// Caller must ensure memory attribute indices match active page tables and run at EL1 or higher.
#[inline(always)]
pub unsafe fn write_mair_el1(val: u64) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr mair_el1, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Reads `ESR_EL1` (Exception Syndrome Register EL1).
#[inline(always)]
pub fn read_esr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `ESR_EL1` has no side effects.
    unsafe { asm!("mrs {}, esr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Reads `FAR_EL1` (Fault Address Register EL1).
#[inline(always)]
pub fn read_far_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `FAR_EL1` has no side effects.
    unsafe { asm!("mrs {}, far_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Reads `ELR_EL1` (Exception Link Register EL1).
#[inline(always)]
pub fn read_elr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `ELR_EL1` has no side effects.
    unsafe { asm!("mrs {}, elr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Reads `SPSR_EL1` (Saved Program Status Register EL1).
#[inline(always)]
pub fn read_spsr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `SPSR_EL1` has no side effects.
    unsafe { asm!("mrs {}, spsr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Reads `TPIDR_EL1` (EL1 Software Thread ID Register).
#[inline(always)]
pub fn read_tpidr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `TPIDR_EL1` has no side effects.
    unsafe { asm!("mrs {}, tpidr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `TPIDR_EL1`.
///
/// # Safety
/// `TPIDR_EL1` is owned by the kernel per-CPU/thread context layer. Caller must run at EL1 or higher.
#[inline(always)]
pub unsafe fn write_tpidr_el1(val: u64) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr tpidr_el1, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Reads `TPIDR_EL0` (EL0 Read/Write Software Thread ID Register).
#[inline(always)]
pub fn read_tpidr_el0() -> u64 {
    let val: u64;
    // SAFETY: `TPIDR_EL0` is readable at EL0+; has no side effects.
    unsafe { asm!("mrs {}, tpidr_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `TPIDR_EL0`.
///
/// # Safety
/// `TPIDR_EL0` holds the userspace TLS pointer and must remain consistent with the active thread.
#[inline(always)]
pub unsafe fn write_tpidr_el0(val: u64) {
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr tpidr_el0, {}", in(reg) val, options(nostack, preserves_flags)) };
}

/// Enables FP/ASIMD access at EL0 and EL1 via `CPACR_EL1.FPEN = 0b11`.
///
/// # Safety
/// Must be called at EL1 (or higher).
#[inline(always)]
pub unsafe fn enable_fp_simd_el1() {
    let mut val: u64;
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("mrs {}, cpacr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val |= 0b11 << 20;
    // SAFETY: The caller supplies the required privilege level and register value.
    unsafe { asm!("msr cpacr_el1, {}", in(reg) val, options(nostack, preserves_flags)) };
    isb();
}
