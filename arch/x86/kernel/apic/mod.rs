//! Local APIC (Linux `arch/x86/kernel/apic/`).

// Linux keeps `apic.c` in `apic/`, so the file repeats the directory name.
#[allow(clippy::module_inception)]
mod apic;

pub use apic::*;
