//! Address-space switch through `TTBR0_EL1` (Linux `arch/arm64/include/asm/mmu_context.h`).

use crate::mmu::{build_tcr_el1, enable_mmu_el1, is_mmu_enabled, VaBits, MAIR_DEFAULT};
use crate::{cacheflush, usermode};

/// Activates the user page-table root at `root_pa` (switches `TTBR0_EL1` if paging is
/// already enabled, otherwise enables EL1 stage-1 paging with 39-bit VA).
///
/// # Safety
/// `root_pa` must reference a valid identity-mapped 4 KiB-aligned translation table tree.
pub unsafe fn switch_mm(root_pa: usize) -> bool {
    // SAFETY: Caller guarantees valid kernel RAM/MMIO identity mappings at `root_pa`.
    let ok = unsafe {
        if is_mmu_enabled() {
            usermode::set_user_ttbr0(root_pa as u64, 0);
            true
        } else {
            enable_mmu_el1(root_pa, build_tcr_el1(VaBits::Bits39, 40), MAIR_DEFAULT)
        }
    };
    if ok {
        cacheflush::icache_inv_all();
    }
    ok
}
