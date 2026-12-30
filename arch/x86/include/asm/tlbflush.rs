//! TLB invalidation, a fence on hosted builds (Linux
//! `arch/x86/include/asm/tlbflush.h`).

/// Invalidates all non-global TLB entries by reloading `CR3`.
#[inline(always)]
pub fn tlbi_vmalle1is() {
    tlbi_vmalle1();
}

/// Invalidates the local TLB by reloading `CR3`.
#[inline(always)]
pub fn tlbi_vmalle1() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: Rewriting the current `CR3` at ring 0 changes no mapping.
    unsafe {
        core::arch::asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    crate::barrier::mb();
}

/// Invalidates the translation of one virtual address (`invlpg`).
#[inline(always)]
pub fn tlbi_vaae1is(va: usize) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: `invlpg` at ring 0 only discards cached translations.
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    {
        let _ = va;
        crate::barrier::mb();
    }
}

/// Generic alias for full TLB flush.
#[inline(always)]
pub fn tlb_flush_all() {
    tlbi_vmalle1is();
}

/// Generic alias for single-page TLB flush.
#[inline(always)]
pub fn tlb_flush_page(va: usize) {
    tlbi_vaae1is(va);
}
