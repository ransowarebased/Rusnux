//! Register access in xAPIC mode (Linux `arch/x86/kernel/apic/apic_flat_64.c`).

use crate::apicdef::{APIC_ICR, APIC_ICR2, APIC_ICR_BUSY};
use crate::barrier;

const ICR_WAIT_SPINS: usize = 1_000_000;

fn register(base: usize, reg: u32) -> *mut u32 {
    (base + reg as usize) as *mut u32
}

/// Reads register `reg` of the page at `base`.
///
/// # Safety
/// The APIC must be in xAPIC mode with its page mapped at `base`.
pub(super) unsafe fn read(base: usize, reg: u32) -> u32 {
    // SAFETY: Forwarded caller contract; `reg` is an APIC register.
    unsafe { register(base, reg).read_volatile() }
}

/// Writes register `reg` of the page at `base`.
///
/// # Safety
/// As for [`read`].
pub(super) unsafe fn write(base: usize, reg: u32, value: u32) {
    // SAFETY: Forwarded caller contract; `reg` is an APIC register.
    unsafe { register(base, reg).write_volatile(value) }
}

/// Waits until the xAPIC ICR delivery status bit clears.
///
/// # Safety
/// As for [`read`].
unsafe fn wait_icr_idle(base: usize) -> bool {
    for _ in 0..ICR_WAIT_SPINS {
        // SAFETY: Forwarded caller contract.
        if (unsafe { read(base, APIC_ICR) } & APIC_ICR_BUSY) == 0 {
            return true;
        }
        barrier::cpu_relax();
    }
    false
}

/// Sends an IPI via the xAPIC `ICR2`/`ICR` MMIO registers.
///
/// # Safety
/// As for [`read`].
pub(super) unsafe fn write_icr(base: usize, apic_id: u32, icr_low: u32, has_dest: bool) -> bool {
    // SAFETY: Forwarded caller contract.
    unsafe {
        if !wait_icr_idle(base) {
            return false;
        }
        if has_dest {
            write(base, APIC_ICR2, (apic_id & 0xff) << 24);
        }
        write(base, APIC_ICR, icr_low);
        wait_icr_idle(base)
    }
}
