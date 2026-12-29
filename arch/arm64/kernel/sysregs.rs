//! Typed AArch64 system register helpers, barriers, cache, and TLB ops.

use core::arch::asm;

// ---------------------------------------------------------------------------
// Exception level & CPU identification
// ---------------------------------------------------------------------------

/// Returns the current Exception Level (`0`..=`3`).
#[inline(always)]
pub fn current_el() -> u8 {
    let val: u64;
    // SAFETY: `CurrentEL` is readable at EL1–EL3 (traps at EL0); `nomem`/`nostack`/`preserves_flags`.
    unsafe { asm!("mrs {}, CurrentEL", out(reg) val, options(nomem, nostack, preserves_flags)) };
    ((val >> 2) & 0x3) as u8
}

/// Reads `MIDR_EL1` (Main ID Register).
#[inline(always)]
pub fn read_midr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `MIDR_EL1` has no side effects.
    unsafe { asm!("mrs {}, midr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Decoded `MIDR_EL1` fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MidrInfo {
    /// Implementer code (`MIDR_EL1[31:24]`).
    pub implementer: u8,
    /// Variant number (`MIDR_EL1[23:20]`).
    pub variant: u8,
    /// Architecture field (`MIDR_EL1[19:16]`).
    pub architecture: u8,
    /// Primary part number (`MIDR_EL1[15:4]`).
    pub part_num: u16,
    /// Revision number (`MIDR_EL1[3:0]`).
    pub revision: u8,
}

impl MidrInfo {
    /// Decodes raw `MIDR_EL1` bitfields into a [`MidrInfo`] struct.
    pub const fn decode(raw: u64) -> Self {
        Self {
            implementer: ((raw >> 24) & 0xff) as u8,
            variant: ((raw >> 20) & 0x0f) as u8,
            architecture: ((raw >> 16) & 0x0f) as u8,
            part_num: ((raw >> 4) & 0xfff) as u16,
            revision: (raw & 0x0f) as u8,
        }
    }

    /// True on Qualcomm Kryo 260 Silver (little) cores (`0x51:0x801`).
    pub const fn is_kryo260_little(self) -> bool {
        self.implementer == 0x51 && self.part_num == 0x801
    }

    /// True on Qualcomm Kryo 260 Gold (big) cores (`0x51:0x800`).
    pub const fn is_kryo260_big(self) -> bool {
        self.implementer == 0x51 && self.part_num == 0x800
    }
}

/// Reads `MPIDR_EL1` (Multiprocessor Affinity Register).
#[inline(always)]
pub fn read_mpidr_el1() -> u64 {
    let val: u64;
    // SAFETY: Assumes caller runs at EL1 or higher; reading `MPIDR_EL1` has no side effects.
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Extracts Aff0..Aff2 affinity bits from `MPIDR_EL1`.
#[inline(always)]
pub const fn mpidr_affinity(mpidr: u64) -> u32 {
    (mpidr & 0x00ff_ffff) as u32
}

/// Extracts Aff0 from `MPIDR_EL1`.
#[inline(always)]
pub const fn mpidr_aff0(mpidr: u64) -> u8 {
    (mpidr & 0xff) as u8
}

/// Extracts Aff1 (cluster / Qualcomm core-in-cluster) from `MPIDR_EL1`.
#[inline(always)]
pub const fn mpidr_aff1(mpidr: u64) -> u8 {
    ((mpidr >> 8) & 0xff) as u8
}

/// Extracts Aff2 from `MPIDR_EL1`.
#[inline(always)]
pub const fn mpidr_aff2(mpidr: u64) -> u8 {
    ((mpidr >> 16) & 0xff) as u8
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
        0b0010 => 40,
        0b0011 => 42,
        0b0100 => 44,
        0b0101 => 48,
        0b0110 => 52,
        _ => 40,
    }
}

/// Encodes `TCR_EL1.IPS` field for a given physical address width.
#[inline(always)]
pub const fn ips_from_pa_bits(pa_bits: u8) -> u64 {
    match pa_bits {
        32 => 0b000,
        36 => 0b001,
        40 => 0b010,
        42 => 0b011,
        44 => 0b100,
        48 => 0b101,
        52 => 0b110,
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

// ---------------------------------------------------------------------------
// Generic timer registers
// ---------------------------------------------------------------------------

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
    unsafe { asm!("mrs {}, cntv_tval_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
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
    unsafe { asm!("mrs {}, cntv_cval_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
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
    unsafe { asm!("mrs {}, cntp_tval_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Reads `CNTP_CVAL_EL0` (EL1 physical timer compare value).
#[inline(always)]
pub fn read_cntp_cval_el0() -> u64 {
    let val: u64;
    // SAFETY: Reading `CNTP_CVAL_EL0` has no side effects (assumes EL1+ or EL0 access enabled).
    unsafe { asm!("mrs {}, cntp_cval_el0", out(reg) val, options(nomem, nostack, preserves_flags)) };
    val
}

/// Writes `CNTP_CVAL_EL0` (EL1 physical timer compare value).
#[inline(always)]
pub fn write_cntp_cval_el0(val: u64) {
    // SAFETY: Assumes caller runs at EL1+ (or EL0 with physical timer access enabled).
    unsafe { asm!("msr cntp_cval_el0, {}", in(reg) val, options(nostack, preserves_flags)) };
}

// ---------------------------------------------------------------------------
// DAIF & IRQ guards
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Barriers & wait instructions
// ---------------------------------------------------------------------------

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

/// Send Event wake-up hint (`sev`).
#[inline(always)]
pub fn sev() {
    // SAFETY: `sev` signals the PE event register with no memory or flag side effects.
    unsafe { asm!("sev", options(nomem, nostack, preserves_flags)) };
}

// ---------------------------------------------------------------------------
// Cache & TLB maintenance
// ---------------------------------------------------------------------------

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
        isb();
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
        isb();
        asm!("mrs {}, par_el1", out(reg) par, options(nomem, nostack, preserves_flags));
    }
    restore_daif(prev);
    (par & 1) == 0
}

// ---------------------------------------------------------------------------
// Volatile MMIO helpers
// ---------------------------------------------------------------------------

/// Performs a volatile 8-bit MMIO read from `addr`.
///
/// # Safety
/// `addr` must be a valid, mapped MMIO address supporting 8-bit reads without
/// violating device access ordering or causing undefined behavior.
#[inline(always)]
pub unsafe fn mmio_read8(addr: usize) -> u8 {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::read_volatile(addr as *const u8) }
}

/// Performs a volatile 8-bit MMIO write of `val` to `addr`.
///
/// # Safety
/// `addr` must be a valid, mapped MMIO address supporting 8-bit writes without
/// violating device access ordering or causing undefined behavior.
#[inline(always)]
pub unsafe fn mmio_write8(addr: usize, val: u8) {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::write_volatile(addr as *mut u8, val) };
}

/// Performs a volatile 16-bit MMIO read from `addr`.
///
/// # Safety
/// `addr` must be 2-byte aligned and point to a valid, mapped MMIO register
/// supporting 16-bit reads.
#[inline(always)]
pub unsafe fn mmio_read16(addr: usize) -> u16 {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::read_volatile(addr as *const u16) }
}

/// Performs a volatile 16-bit MMIO write of `val` to `addr`.
///
/// # Safety
/// `addr` must be 2-byte aligned and point to a valid, mapped MMIO register
/// supporting 16-bit writes.
#[inline(always)]
pub unsafe fn mmio_write16(addr: usize, val: u16) {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::write_volatile(addr as *mut u16, val) };
}

/// Performs a volatile 32-bit MMIO read from `addr`.
///
/// # Safety
/// `addr` must be 4-byte aligned and point to a valid, mapped MMIO register
/// supporting 32-bit reads.
#[inline(always)]
pub unsafe fn mmio_read32(addr: usize) -> u32 {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

/// Performs a volatile 32-bit MMIO write of `val` to `addr`.
///
/// # Safety
/// `addr` must be 4-byte aligned and point to a valid, mapped MMIO register
/// supporting 32-bit writes.
#[inline(always)]
pub unsafe fn mmio_write32(addr: usize, val: u32) {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) };
}

/// Performs a volatile 64-bit MMIO read from `addr`.
///
/// # Safety
/// `addr` must be 8-byte aligned and point to a valid, mapped MMIO register
/// supporting 64-bit reads.
#[inline(always)]
pub unsafe fn mmio_read64(addr: usize) -> u64 {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::read_volatile(addr as *const u64) }
}

/// Performs a volatile 64-bit MMIO write of `val` to `addr`.
///
/// # Safety
/// `addr` must be 8-byte aligned and point to a valid, mapped MMIO register
/// supporting 64-bit writes.
#[inline(always)]
pub unsafe fn mmio_write64(addr: usize, val: u64) {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::write_volatile(addr as *mut u64, val) };
}
