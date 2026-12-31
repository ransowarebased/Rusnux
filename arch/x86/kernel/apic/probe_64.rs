//! Choice of the local APIC mode (Linux `arch/x86/kernel/apic/probe_64.c`).

use crate::msr_index::{
    MSR_IA32_APICBASE_BASE, MSR_IA32_APICBASE_ENABLE, MSR_IA32_APICBASE_X2APIC_ENABLE,
};

/// How the local APIC registers are accessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApicMode {
    /// xAPIC: memory-mapped page at this physical address.
    Xapic(usize),
    /// x2APIC: MSRs.
    X2apic,
}

/// Chooses the mode for an `IA32_APIC_BASE` value: x2APIC if the CPU has it or
/// firmware already enabled it, else xAPIC with its page below 4 GiB. `None` if
/// the APIC is disabled or its page is out of reach.
pub const fn select_mode(apicbase: u64, has_x2apic: bool) -> Option<ApicMode> {
    if apicbase & MSR_IA32_APICBASE_ENABLE == 0 {
        return None;
    }
    if has_x2apic || apicbase & MSR_IA32_APICBASE_X2APIC_ENABLE != 0 {
        return Some(ApicMode::X2apic);
    }
    match apicbase & MSR_IA32_APICBASE_BASE {
        base if base >> 32 == 0 => Some(ApicMode::Xapic(base as usize)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_selection() {
        let xapic = Some(ApicMode::Xapic(0xfee0_0000));
        // Reset value on the boot CPU: enabled, BSP flag set.
        assert_eq!(select_mode(0xfee0_0900, false), xapic);
        assert_eq!(select_mode(0xfee0_0800, false), xapic);
        // Supported by the CPU, or left enabled by firmware.
        assert_eq!(select_mode(0xfee0_0900, true), Some(ApicMode::X2apic));
        assert_eq!(select_mode(0xfee0_0d00, false), Some(ApicMode::X2apic));
        // The page address does not matter to x2APIC.
        assert_eq!(select_mode(0x1_fee0_0900, true), Some(ApicMode::X2apic));
        assert_eq!(select_mode(0x1_fee0_0900, false), None);
        // Disabled, whatever the CPU supports.
        assert_eq!(select_mode(0xfee0_0100, true), None);
        assert_eq!(select_mode(0xfee0_0500, false), None);
        assert_eq!(select_mode(0, false), None);
    }
}
