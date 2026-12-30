//! Qualcomm `qcom,pshold` power-off and emergency restart driver.
//!
//! Matches DT `compatible = "qcom,pshold"` and binds the translated `pshold-base`
//! register window. Falls back from `PSCI_SYSTEM_RESET` (SMC) to `PS_HOLD = 0`
//! and finally the APSS watchdog immediate-bite path.

use core::sync::atomic::{AtomicUsize, Ordering};

use rusnux_arch_aarch64::psci::{self, Conduit, PsciClient};
use rusnux_arch_aarch64::{barrier, io, irqflags, smccc};
use rusnux_kernel_core::fdt::address::Device;

use crate::platform::{checked_mmio, InitcallLevel, PlatformDriver, ProbeContext};
use crate::qcom_wdt;

/// DT-probed `PS_HOLD` MMIO address (`0` when unbound).
static PSHOLD_BASE: AtomicUsize = AtomicUsize::new(0);

/// Probes a `qcom,pshold` node and records its `pshold-base` register address.
///
/// Performs no MMIO accesses during probe.
pub fn dt_probe(dev: Device<'_, '_>, _ctx: &ProbeContext) -> Result<(), i32> {
    let range = dev
        .named_reg("pshold-base", 0)
        .and_then(|r| checked_mmio(r, 4))
        .ok_or(-19)?;
    PSHOLD_BASE.store(range.base as usize, Ordering::Release);
    Ok(())
}

/// Platform driver descriptor for `qcom,pshold`.
pub static PLATFORM_DRIVER: PlatformDriver = PlatformDriver {
    name: "msm-poweroff",
    of_match_table: &["qcom,pshold"],
    level: InitcallLevel::Device,
    probe: dt_probe,
};

/// Returns the probed `PS_HOLD` MMIO base address, if bound.
pub fn base() -> Option<usize> {
    let addr = PSHOLD_BASE.load(Ordering::Acquire);
    (addr != 0).then_some(addr)
}

/// Deasserts `PS_HOLD` (writes `0`) to request an immediate SoC reset, if bound.
pub fn pshold_trigger() {
    if let Some(addr) = base() {
        // SAFETY: `dt_probe` verified the `pshold-base` window covers at least 4 bytes
        // and the board MMU mapping exposes it as device memory.
        unsafe { io::mmio_write32(addr, 0) };
        barrier::dsb_sy();
    }
}

/// Requests an emergency SoC reset without taking any locks.
///
/// Order: raw `PSCI_SYSTEM_RESET` over SMC, `PS_HOLD = 0`, APSS watchdog
/// immediate bite, then the blocking PSCI client fallback.
pub fn emergency_reset() -> ! {
    // Never acquire console, USB, or ramoops locks on a reset path. The
    // interrupted CPU may own any of them and never release it.
    irqflags::disable_all_exceptions();
    let psci = PsciClient::new(Conduit::Smc);
    let _ = smccc::smc_call(psci::fid::PSCI_SYSTEM_RESET, [0; 6]);
    pshold_trigger();
    qcom_wdt::restart();
    psci.system_reset()
}
