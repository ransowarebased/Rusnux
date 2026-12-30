//! Reset and power off (Linux `arch/x86/kernel/reboot.c`). No ACPI or keyboard
//! controller method is driven yet, so both park the CPU.

use super::process::park_cpu;

/// Configures the reset method (none is implemented: returns `false`).
pub fn set_reset_method(_method: &str) -> bool {
    false
}

/// Resets the machine (parks the CPU).
pub fn system_reset() -> ! {
    park_cpu()
}

/// Powers off the machine (parks the CPU).
pub fn system_off() -> ! {
    park_cpu()
}
