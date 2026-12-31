//! Local APIC (Linux `arch/x86/kernel/apic/`).

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
mod apic_flat_64;
mod local_apic;
mod probe_64;
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
mod x2apic_phys;

pub use local_apic::*;
pub use probe_64::*;
