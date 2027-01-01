//! MSR numbers and bits (Linux `arch/x86/include/asm/msr-index.h`).

/// Local APIC base address and mode.
pub const MSR_IA32_APICBASE: u32 = 0x1b;
/// `IA32_APIC_BASE`: x2APIC mode.
pub const MSR_IA32_APICBASE_X2APIC_ENABLE: u64 = 1 << 10;
/// `IA32_APIC_BASE`: APIC enabled.
pub const MSR_IA32_APICBASE_ENABLE: u64 = 1 << 11;
/// `IA32_APIC_BASE`: physical address of the xAPIC register page.
pub const MSR_IA32_APICBASE_BASE: u64 = 0x000f_ffff_ffff_f000;
/// Extended feature enables.
pub const MSR_EFER: u32 = 0xc000_0080;
/// `SYSCALL`/`SYSRET` segment selectors.
pub const MSR_STAR: u32 = 0xc000_0081;
/// 64-bit `SYSCALL` entry point.
pub const MSR_LSTAR: u32 = 0xc000_0082;
/// `RFLAGS` bits cleared on `SYSCALL`.
pub const MSR_SYSCALL_MASK: u32 = 0xc000_0084;
/// `FS` segment base, the x86-64 user TLS pointer.
pub const MSR_FS_BASE: u32 = 0xc000_0100;
/// `GS` segment base, active kernel per-CPU pointer in Ring 0.
pub const MSR_GS_BASE: u32 = 0xc000_0101;
/// Swapped `GS` base exchanged with [`MSR_GS_BASE`] by `swapgs`.
pub const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;

/// `EFER`: enable `SYSCALL`/`SYSRET`.
pub const EFER_SCE: u64 = 1 << 0;
/// `EFER`: enable no-execute page protection.
pub const EFER_NXE: u64 = 1 << 11;
