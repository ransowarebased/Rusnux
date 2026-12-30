//! Userspace ABI for the selected target. Hosted tests emulate ARM64.

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
mod target {
    /// The standalone x86 boot path does not provide a vDSO yet.
    pub const VDSO: &[u8] = &[];
    /// ELF machine number for x86-64.
    pub const ELF_MACHINE: u16 = 62;
    /// Default `utsname.machine` identifier for x86-64.
    pub const UTS_MACHINE: &str = "x86_64";
    /// Human-readable architecture label for banners.
    pub const ARCH_NAME: &str = "x86-64";
    /// Default `utsname.version` banner for x86-64.
    pub const UTS_VERSION: &str = "#1 SMP PREEMPT Rusnux x86-64";
    pub use rusnux_uapi::asm_x86::{stat::Stat, unistd_64 as syscall_nr};
    /// Convert the kernel-internal `stat` to the userspace layout.
    pub fn user_stat(st: rusnux_uapi::types::Stat) -> Stat {
        st.into()
    }
}

#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
mod target {
    /// Linked userspace helper page.
    pub const VDSO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vdso.so"));
    /// ELF machine number for AArch64.
    pub const ELF_MACHINE: u16 = super::EM_AARCH64 as u16;
    /// Default `utsname.machine` identifier for AArch64.
    pub const UTS_MACHINE: &str = "aarch64";
    /// Human-readable architecture label for banners.
    pub const ARCH_NAME: &str = "AArch64";
    /// Default `utsname.version` banner for AArch64.
    pub const UTS_VERSION: &str = "#1 SMP PREEMPT Rusnux AArch64";
    pub use rusnux_uapi::{syscall_nr, types::Stat};
    /// The kernel-internal `stat` already has the userspace layout.
    pub fn user_stat(st: Stat) -> Stat {
        st
    }
}

pub use target::{syscall_nr, user_stat, Stat};
pub use target::{ARCH_NAME, ELF_MACHINE, UTS_MACHINE, UTS_VERSION, VDSO};
/// Audit flag for 64-bit processes.
pub const AUDIT_ARCH_64BIT: u32 = 0x8000_0000;
/// Audit flag for little-endian processes.
pub const AUDIT_ARCH_LE: u32 = 0x4000_0000;
/// Audit architecture of the selected userspace ABI.
pub const AUDIT_ARCH: u32 = AUDIT_ARCH_64BIT | AUDIT_ARCH_LE | ELF_MACHINE as u32;
/// ELF identifier for AArch64.
pub const EM_AARCH64: u32 = 183;
/// Audit identifier for little-endian ARM64.
pub const AUDIT_ARCH_AARCH64: u32 = AUDIT_ARCH_64BIT | AUDIT_ARCH_LE | EM_AARCH64;
