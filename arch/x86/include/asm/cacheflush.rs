//! Cache maintenance (Linux `arch/x86/include/asm/cacheflush.h`).
//!
//! Write-back RAM is coherent for DMA; `clwb`/`clflushopt` need CPUID probing,
//! which early boot does not do yet.

/// Returns the architectural x86_64 cache line size (64 bytes).
#[inline(always)]
pub fn dcache_line_size() -> usize {
    64
}

/// Cleans D-cache range (ordered via `sfence`; TODO: probe `clwb` via CPUID).
#[inline(always)]
pub fn clean_dcache_range(_addr: usize, _len: usize) {
    crate::barrier::wmb();
}

/// Invalidates D-cache range (ordered via `lfence`; coherent on WB DRAM).
///
/// # Safety
/// Matches the architecture contract.
#[inline(always)]
pub unsafe fn inv_dcache_range(_addr: usize, _len: usize) {
    crate::barrier::rmb();
}

/// Cleans and invalidates D-cache range (ordered via `mfence`).
#[inline(always)]
pub fn clean_inv_dcache_range(_addr: usize, _len: usize) {
    crate::barrier::mb();
}

/// Invalidates instruction cache (no-op on x86_64 coherent I-cache).
#[inline(always)]
pub fn icache_inv_all() {
    crate::barrier::isb();
}

/// Flushes persistent memory range (TODO: emit `clwb` when CPUID bit is set).
#[inline(always)]
pub fn wb_cache_pmem(_addr: usize, _len: usize) {
    crate::barrier::wmb();
}
