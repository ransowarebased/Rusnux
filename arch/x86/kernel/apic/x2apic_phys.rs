//! Register access in x2APIC mode (Linux `arch/x86/kernel/apic/x2apic_phys.c`).

use crate::apicdef::{APIC_BASE_MSR, APIC_ICR};
use crate::barrier;
use crate::msr::{rdmsr, wrmsr};
use crate::msr_index::{MSR_IA32_APICBASE, MSR_IA32_APICBASE_X2APIC_ENABLE};

/// Switches the enabled APIC to x2APIC mode, if it is not in it already.
///
/// # Safety
/// Must run at ring 0 on a CPU with x2APIC and the APIC enabled.
pub(super) unsafe fn enable() {
    // SAFETY: Forwarded caller contract.
    unsafe {
        let apicbase = rdmsr(MSR_IA32_APICBASE);
        wrmsr(
            MSR_IA32_APICBASE,
            apicbase | MSR_IA32_APICBASE_X2APIC_ENABLE,
        );
    }
}

/// Reads register `reg`.
///
/// # Safety
/// The APIC must be in x2APIC mode.
pub(super) unsafe fn read(reg: u32) -> u32 {
    // SAFETY: Forwarded caller contract; `reg` is an APIC register.
    unsafe { rdmsr(APIC_BASE_MSR + (reg >> 4)) as u32 }
}

/// Writes register `reg`.
///
/// # Safety
/// As for [`read`].
pub(super) unsafe fn write(reg: u32, value: u32) {
    // SAFETY: Forwarded caller contract; `reg` is an APIC register.
    unsafe { wrmsr(APIC_BASE_MSR + (reg >> 4), value.into()) }
}

/// Sends an IPI via the single 64-bit x2APIC ICR MSR (`0x830`).
///
/// # Safety
/// The APIC must be in x2APIC mode and `icr_low` must encode a legal x2APIC command.
pub(super) unsafe fn write_icr(apic_id: u32, icr_low: u32) {
    let val = (u64::from(apic_id) << 32) | u64::from(icr_low);
    // Intel SDM recommends a memory fence before the non-serializing ICR WRMSR.
    barrier::mb();
    // SAFETY: Forwarded caller contract; `0x830` is the x2APIC ICR MSR.
    unsafe { wrmsr(APIC_BASE_MSR + (APIC_ICR >> 4), val) };
}
