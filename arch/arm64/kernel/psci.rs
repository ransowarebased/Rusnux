//! Keep the boot CPU's PSCI reset method available to uncached secondaries.
use crate::platform;
use core::sync::atomic::{AtomicU8, Ordering};
use rusnux_arch_aarch64::psci::{Conduit, PsciClient};

// Keep the firmware conduit available even if discovery fails before
// board MMIO has been validated. Never guess a conduit for an unknown DT.
static RESET_CONDUIT: AtomicU8 = AtomicU8::new(0);
const SMC: u8 = 1;
const HVC: u8 = 2;

/// Records the firmware PSCI conduit for emergency reset paths.
pub(super) fn set_reset_client(psci: PsciClient) {
    let conduit = match psci.conduit() {
        Conduit::Smc => SMC,
        Conduit::Hvc => HVC,
    };
    RESET_CONDUIT.store(conduit, Ordering::Release);
    platform::clean_for_secondary(&RESET_CONDUIT);
}

/// Halt rather than invoking an unverified firmware conduit.
pub(super) fn reset_client() -> PsciClient {
    let conduit = match RESET_CONDUIT.load(Ordering::Acquire) {
        SMC => Conduit::Smc,
        HVC => Conduit::Hvc,
        _ => rusnux_arch_aarch64::boot::park_cpu(),
    };
    PsciClient::new(conduit)
}
