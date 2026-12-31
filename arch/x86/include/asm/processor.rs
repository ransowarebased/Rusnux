//! CPU features, task context and the user TLS base (Linux `arch/x86/include/asm/processor.h`).

pub use crate::context::{switch_context, TaskContext};

/// Sets the userspace TLS pointer, the `FS` segment base.
///
/// Hosted builds only record the value.
///
/// # Safety
/// `val` must be a canonical address and belong to the task about to run.
#[inline(always)]
pub unsafe fn set_user_tls(val: u64) {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: `FS_BASE` exists on every x86-64 CPU; the caller passes a
    // canonical address, and the kernel does not address memory through `FS`.
    unsafe {
        crate::msr::wrmsr(crate::msr_index::MSR_FS_BASE, val);
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    // SAFETY: Forwarded with caller contract.
    unsafe {
        rusnux_asm_generic::processor::set_user_tls(val);
    }
}

/// Reads the userspace TLS pointer, the `FS` segment base.
#[inline(always)]
pub fn get_user_tls() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: Kernel code runs at ring 0 and `FS_BASE` exists on every x86-64 CPU.
    unsafe {
        crate::msr::rdmsr(crate::msr_index::MSR_FS_BASE)
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    rusnux_asm_generic::processor::get_user_tls()
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
const CPUID_01H_ECX_X2APIC: u32 = 1 << 21;

/// Feature bits in `ECX` of `CPUID` leaf 1.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline]
pub(crate) fn cpuid_1_ecx() -> u32 {
    let ecx: u32;
    // SAFETY: `CPUID` is unprivileged and every x86-64 CPU has leaf 1. `rbx` is
    // preserved because LLVM reserves it.
    unsafe {
        core::arch::asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "mov rbx, {tmp}",
            tmp = out(reg) _,
            inout("eax") 1 => _,
            lateout("ecx") ecx,
            lateout("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    ecx
}

/// Whether the CPU supports x2APIC mode.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline]
pub(crate) fn has_x2apic() -> bool {
    cpuid_1_ecx() & CPUID_01H_ECX_X2APIC != 0
}
