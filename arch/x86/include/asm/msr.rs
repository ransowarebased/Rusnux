//! Model-specific register access (Linux `arch/x86/include/asm/msr.h`). Hosted
//! builds have no accessors: the instructions are privileged.

/// Reads the MSR `msr`.
///
/// # Safety
/// Caller must run at ring 0 and `msr` must exist on this CPU.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline(always)]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: Caller guarantees ring-0 privilege and a valid index.
    unsafe {
        core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi,
            options(nomem, nostack, preserves_flags));
    }
    u64::from(hi) << 32 | u64::from(lo)
}

/// Writes `value` to the MSR `msr`.
///
/// # Safety
/// Caller must run at ring 0; `msr` must exist and accept `value`.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline(always)]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    // SAFETY: Caller guarantees ring-0 privilege, a valid index and value.
    unsafe {
        core::arch::asm!("wrmsr", in("ecx") msr, in("eax") value as u32,
            in("edx") (value >> 32) as u32, options(nostack, preserves_flags));
    }
}
