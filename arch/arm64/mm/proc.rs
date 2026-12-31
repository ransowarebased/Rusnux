//! EL1 translation regime setup (Linux `arch/arm64/mm/proc.S`).

use crate::mmu::{VaBits, MAIR_DEFAULT};
use crate::{barrier, cacheflush, sysreg, tlbflush};

/// Builds a `TCR_EL1` value for 4 KiB granule, Inner-Shareable WB table walks.
pub const fn build_tcr_el1(va_bits: VaBits, pa_bits: u8) -> u64 {
    let tsz = va_bits.tsz();
    let ips = sysreg::ips_from_pa_bits(pa_bits);
    // T0SZ, IRGN0=WBWA, ORGN0=WBWA, SH0=IS, TG0=4K (0b00 in bits [15:14]).
    let ttbr0 = tsz | (0b01 << 8) | (0b01 << 10) | (0b11 << 12);
    // T1SZ, IRGN1=WBWA, ORGN1=WBWA, SH1=IS, TG1=4K (0b10)
    let ttbr1 = (tsz << 16) | (0b01 << 24) | (0b01 << 26) | (0b11 << 28) | (0b10 << 30);
    ttbr0 | ttbr1 | (ips << 32)
}

/// Programs `MAIR_EL1`, `TCR_EL1`, `TTBR0_EL1`, `TTBR1_EL1`, invalidates TLB,
/// and enables MMU + caches in `SCTLR_EL1`.
///
/// # Safety
/// The caller must ensure the currently executing PC, stack, and active MMIO
/// regions are validly mapped (typically identity-mapped in `ttbr0_pa`).
pub unsafe fn enable_mmu(ttbr0_pa: usize, ttbr1_pa: usize, tcr: u64, mair: u64) {
    barrier::dsb_sy();
    // SAFETY: The caller provides the EL1 translation regime and valid page tables.
    unsafe {
        sysreg::write_mair_el1(mair);
        sysreg::write_tcr_el1(tcr);
        sysreg::write_ttbr0_el1(ttbr0_pa as u64);
        sysreg::write_ttbr1_el1(ttbr1_pa as u64);
    }
    barrier::isb();
    tlbflush::tlbi_vmalle1();

    let mut sctlr = sysreg::read_sctlr_el1();
    sctlr |= sysreg::sctlr::M | sysreg::sctlr::C | sysreg::sctlr::I;
    // SAFETY: The caller provides the EL1 translation regime and valid page tables.
    unsafe { sysreg::write_sctlr_el1(sctlr) };
    barrier::dsb_sy();
    barrier::isb();
}

/// Enables the EL1 MMU using a single unified `TTBR0_EL1` table (setting
/// `TTBR1_EL1 = 0` and checking `CurrentEL == 1`).
///
/// # Safety
/// The caller must ensure `ttbr0_pa` identity-maps all executing kernel text,
/// data, stack, and active MMIO peripherals before calling.
pub unsafe fn enable_mmu_el1(ttbr0_pa: usize, tcr: u64, mair: u64) -> bool {
    if sysreg::current_el() != 1 {
        return false;
    }
    barrier::dsb_sy();
    cacheflush::icache_inv_all();
    // SAFETY: The caller provides the EL1 translation regime and valid page tables.
    unsafe {
        sysreg::write_mair_el1(mair);
        sysreg::write_tcr_el1(tcr);
        sysreg::write_ttbr0_el1(ttbr0_pa as u64);
        sysreg::write_ttbr1_el1(0);
    }
    barrier::isb();
    tlbflush::tlbi_vmalle1();

    let mut sctlr = sysreg::read_sctlr_el1();
    // Ensure WXN is clear when using early RWX mappings, enable M/C/I.
    sctlr &= !sysreg::sctlr::WXN;
    sctlr |= sysreg::sctlr::M | sysreg::sctlr::C | sysreg::sctlr::I;
    // SAFETY: The caller provides the EL1 translation regime and valid page tables.
    unsafe { sysreg::write_sctlr_el1(sctlr) };
    barrier::dsb_sy();
    barrier::isb();
    true
}

/// Returns `true` if the EL1 MMU (`SCTLR_EL1.M`) is currently enabled.
#[inline]
pub fn is_mmu_enabled() -> bool {
    (sysreg::read_sctlr_el1() & sysreg::sctlr::M) != 0
}

/// Returns the architectural paging status register (`SCTLR_EL1`).
#[inline]
pub fn paging_status() -> u64 {
    sysreg::read_sctlr_el1()
}

/// Enables EL1 stage-1 paging using `root_pa` with default 39-bit VA and `MAIR_DEFAULT`.
///
/// # Safety
/// `root_pa` must reference a valid identity-mapped 4 KiB-aligned page table tree.
pub unsafe fn enable_kernel_mmu(root_pa: usize) -> bool {
    let pa_bits = sysreg::pa_range_bits(sysreg::read_id_aa64mmfr0_el1());
    let tcr = build_tcr_el1(VaBits::Bits39, pa_bits);
    // SAFETY: Caller guarantees `root_pa` holds valid identity mappings.
    unsafe { enable_mmu_el1(root_pa, tcr, MAIR_DEFAULT) }
}
