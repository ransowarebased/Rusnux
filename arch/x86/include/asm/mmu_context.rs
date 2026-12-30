//! Address-space switch through `CR3` (Linux `arch/x86/include/asm/mmu_context.h`).

/// Makes the four-level tree at `root_pa` the active address space.
///
/// Sets `EFER.NXE` first (the trees use NX) and drops global translations left
/// by firmware. Returns `false`, without switching, for an unaligned root, when
/// five-level paging is active, or on hosted builds. `CR4.SMAP` must be clear:
/// the kernel reads user memory directly.
///
/// # Safety
/// The tree must identity-map the running code, stack, descriptor tables and
/// every device window in use, and stay allocated while it is active.
pub unsafe fn switch_mm(root_pa: usize) -> bool {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        const EFER: u32 = 0xC000_0080;
        const EFER_NXE: u32 = 1 << 11;
        const CR4_PGE: u64 = 1 << 7;
        const CR4_LA57: u64 = 1 << 12;
        let cr4: u64;
        // SAFETY: Reading `CR4` at ring 0 has no side effects.
        unsafe {
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        }
        if root_pa & 0xfff != 0 || cr4 & CR4_LA57 != 0 {
            return false;
        }
        // SAFETY: Ring 0 on x86-64, where `EFER` exists and NX is architecturally
        // available; only NXE changes.
        unsafe {
            let (lo, hi): (u32, u32);
            core::arch::asm!("rdmsr", in("ecx") EFER, out("eax") lo, out("edx") hi,
                options(nomem, nostack, preserves_flags));
            if lo & EFER_NXE == 0 {
                core::arch::asm!("wrmsr", in("ecx") EFER, in("eax") lo | EFER_NXE, in("edx") hi,
                    options(nostack, preserves_flags));
            }
        }
        // SAFETY: The caller guarantees the tree maps everything the kernel is using.
        unsafe {
            core::arch::asm!("mov cr3, {}", in(reg) root_pa, options(nostack, preserves_flags));
        }
        if cr4 & CR4_PGE != 0 {
            // SAFETY: Clearing PGE only discards cached translations.
            unsafe {
                core::arch::asm!("mov cr4, {}", in(reg) cr4 & !CR4_PGE,
                    options(nostack, preserves_flags));
            }
        }
        true
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    {
        let _ = root_pa;
        false
    }
}

/// Physical address of the active root table, `None` on hosted builds.
pub(crate) fn current_root() -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let cr3: u64;
        // SAFETY: Reading `CR3` at ring 0 has no side effects.
        unsafe {
            core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        }
        Some((cr3 & crate::mmu::ADDR_MASK) as usize)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    None
}
