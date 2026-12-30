//! Keep the boot CPU's PSCI reset method available to uncached secondaries.
use crate::boot::park_cpu;
use crate::psci::{Conduit, PsciClient};
use crate::{cacheflush, sysreg};
use core::sync::atomic::{AtomicU8, Ordering};

// Keep the firmware conduit available even if discovery fails before
// board MMIO has been validated. Never guess a conduit for an unknown DT.
static RESET_CONDUIT: AtomicU8 = AtomicU8::new(0);
const SMC: u8 = 1;
const HVC: u8 = 2;

#[inline]
fn clean_for_secondary<T>(val: &T) {
    #[cfg(target_arch = "aarch64")]
    if (sysreg::read_sctlr_el1() & sysreg::sctlr::C) != 0 {
        cacheflush::clean_dcache_range(core::ptr::from_ref(val) as usize, core::mem::size_of::<T>());
    }
    #[cfg(not(target_arch = "aarch64"))]
    let _ = val;
}

/// Records the firmware PSCI conduit for emergency reset paths.
pub fn set_reset_client(psci: PsciClient) {
    let conduit = match psci.conduit() {
        Conduit::Smc => SMC,
        Conduit::Hvc => HVC,
    };
    RESET_CONDUIT.store(conduit, Ordering::Release);
    clean_for_secondary(&RESET_CONDUIT);
}

/// Halt rather than invoking an unverified firmware conduit.
pub fn reset_client() -> PsciClient {
    let conduit = match RESET_CONDUIT.load(Ordering::Acquire) {
        SMC => Conduit::Smc,
        HVC => Conduit::Hvc,
        _ => park_cpu(),
    };
    PsciClient::new(conduit)
}
