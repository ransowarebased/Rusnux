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
    cpuid(1, 0).2
}

/// Executes `CPUID` for `(leaf, subleaf)` and returns `(eax, ebx, ecx, edx)`.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline]
pub(crate) fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
    // SAFETY: `CPUID` is unprivileged on every x86-64 CPU; `rbx` is saved and
    // restored because LLVM reserves it.
    unsafe {
        core::arch::asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "mov rbx, {tmp}",
            tmp = out(reg) _,
            ebx_out = out(reg) ebx,
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            lateout("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
    }
    (eax, ebx, ecx, edx)
}

/// Reads the initial Local APIC ID of the calling CPU via `CPUID` leaf `0xB`
/// (extended topology / x2APIC ID) or leaf `0x1` (`EBX[31:24]`).
#[inline]
pub fn initial_apic_id() -> u32 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let (max_leaf, _, _, _) = cpuid(0, 0);
        if max_leaf >= 0x0b {
            let (_, ebx, _, edx) = cpuid(0x0b, 0);
            if ebx != 0 {
                return edx;
            }
        }
        let (_, ebx, _, _) = cpuid(1, 0);
        ebx >> 24
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    0
}

/// Whether the CPU supports x2APIC mode.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline]
pub(crate) fn has_x2apic() -> bool {
    cpuid_1_ecx() & CPUID_01H_ECX_X2APIC != 0
}
