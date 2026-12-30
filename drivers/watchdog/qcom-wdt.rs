//! Qualcomm APSS watchdog (`qcom,msm-watchdog`), with the 20-bit counters used by SM6125.
//!
//! Probes `compatible = "qcom,msm-watchdog"` from the device tree and exposes both
//! low-level [`QcomWdt`] handles and lock-free global helpers for emergency/early paths.

use core::sync::atomic::{AtomicUsize, Ordering};

use rusnux_arch_aarch64::{barrier, io};
use rusnux_kernel_core::fdt::address::Device;

use crate::platform::{checked_mmio, InitcallLevel, PlatformDriver, ProbeContext};

const WDT_CLK_HZ: u32 = 32_765;
/// Verified SM6125 `APSS WDT` bark/bite counter width (20-bit, max ~31.99s @ 32,765 Hz).
const WDT_MAX_TICKS: u32 = 0x000F_FFFF;
const WDT_MAX_SECS: u32 = WDT_MAX_TICKS / WDT_CLK_HZ;
const WDT_RST_OFF: usize = 0x04;
const WDT_CTL_OFF: usize = 0x08;
const WDT_STS_OFF: usize = 0x0C;
const WDT_BARK_TIME_OFF: usize = 0x10;
const WDT_BITE_TIME_OFF: usize = 0x14;
const WDT_CTL_ENABLE: u32 = 1 << 0;
const WDT_CTL_WAKEUP_ENABLE: u32 = 1 << 1;

/// DT-probed APSS watchdog MMIO base (`0` when unbound).
static WDT_BASE: AtomicUsize = AtomicUsize::new(0);

/// Probes a `qcom,msm-watchdog` node and records its MMIO base without touching hardware.
pub fn dt_probe(dev: Device<'_, '_>, _ctx: &ProbeContext) -> Result<(), i32> {
    let range = dev.reg(0).and_then(|r| checked_mmio(r, 0x18)).ok_or(-19)?;
    WDT_BASE.store(range.base as usize, Ordering::Release);
    Ok(())
}

/// Platform driver descriptor for `qcom,msm-watchdog`.
pub static PLATFORM_DRIVER: PlatformDriver = PlatformDriver {
    name: "qcom-wdt",
    of_match_table: &["qcom,msm-watchdog"],
    level: InitcallLevel::Device,
    probe: dt_probe,
};

fn global_wdt() -> Option<QcomWdt> {
    let base = WDT_BASE.load(Ordering::Acquire);
    if base == 0 {
        return None;
    }
    // SAFETY: `dt_probe` validated the mapped `qcom,msm-watchdog` window (>= 0x18 bytes).
    Some(unsafe { QcomWdt::new(base) })
}

/// Returns `true` if a `qcom,msm-watchdog` node has been probed from DT.
pub fn is_present() -> bool {
    WDT_BASE.load(Ordering::Acquire) != 0
}

/// Arms the probed APSS hardware watchdog (no-op if not probed).
pub fn arm(bark_secs: u32, bite_secs: u32) {
    if let Some(wdt) = global_wdt() {
        wdt.arm(bark_secs, bite_secs);
    }
}

/// Reloads (pets) the probed APSS hardware watchdog (no-op if not probed).
pub fn pet() {
    if let Some(wdt) = global_wdt() {
        wdt.pet();
    }
}

/// Reads `(ctl, sts, bark_ticks, bite_ticks)` from the probed APSS watchdog.
pub fn read() -> (u32, u32, u32, u32) {
    global_wdt().map_or((0, 0, 0, 0), |wdt| wdt.read())
}

/// Triggers an immediate hardware watchdog bite if probed.
pub fn restart() {
    if let Some(wdt) = global_wdt() {
        wdt.restart();
    }
}

/// Handle to a mapped Qualcomm APSS watchdog register window.
pub struct QcomWdt {
    base: usize,
}

impl QcomWdt {
    /// Creates a handle for the watchdog window at `base`.
    ///
    /// # Safety
    /// The APSS watchdog register window must remain mapped and accessible.
    pub unsafe fn new(base: usize) -> Self {
        Self { base }
    }

    /// Arms the watchdog with bark and bite deadlines clamped to the 20-bit counter range.
    pub fn arm(&self, bark_secs: u32, bite_secs: u32) {
        let base = self.base;
        let max_bark_secs = WDT_MAX_SECS.saturating_sub(1);
        let clamped_bark = bark_secs.min(max_bark_secs);
        let clamped_bite = bite_secs
            .min(WDT_MAX_SECS)
            .max(clamped_bark.saturating_add(1));
        let bark_ticks = clamped_bark
            .saturating_mul(WDT_CLK_HZ)
            .clamp(1, WDT_MAX_TICKS.saturating_sub(WDT_CLK_HZ));
        let bite_ticks = clamped_bite
            .saturating_mul(WDT_CLK_HZ)
            .clamp(bark_ticks.saturating_add(WDT_CLK_HZ), WDT_MAX_TICKS);
        // SAFETY: `WDT_BASE` and register offsets (`0x04..=0x14`) are verified directly
        // from `stock_boot/dtb` #8 (`qcom,msm-watchdog`) and `stock_boot/Image`
        // (`msm_watchdog_probe @ 0x53b114..0x53b230`, `wdog_disable @ 0x53b800`).
        unsafe {
            io::mmio_write32(base + WDT_CTL_OFF, 0);
            barrier::dsb_sy();
            io::mmio_write32(base + WDT_BARK_TIME_OFF, bark_ticks);
            io::mmio_write32(base + WDT_BITE_TIME_OFF, bite_ticks);
            io::mmio_write32(base + WDT_CTL_OFF, WDT_CTL_ENABLE | WDT_CTL_WAKEUP_ENABLE);
            io::mmio_write32(base + WDT_RST_OFF, 1);
            barrier::dsb_sy();
        }
    }

    /// Reloads (pets) the watchdog counter.
    pub fn pet(&self) {
        // SAFETY: `WDT_BASE + WDT_RST_OFF` is the verified watchdog reset/pet register.
        unsafe {
            io::mmio_write32(self.base + WDT_RST_OFF, 1);
            barrier::dsb_sy();
        }
    }

    /// Reads `(ctl, sts, bark_ticks, bite_ticks)` from the watchdog registers.
    pub fn read(&self) -> (u32, u32, u32, u32) {
        let base = self.base;
        // SAFETY: Verified read-only accesses to `qcom,msm-watchdog` MMIO registers.
        unsafe {
            (
                io::mmio_read32(base + WDT_CTL_OFF),
                io::mmio_read32(base + WDT_STS_OFF),
                io::mmio_read32(base + WDT_BARK_TIME_OFF),
                io::mmio_read32(base + WDT_BITE_TIME_OFF),
            )
        }
    }

    /// Programs a 1-tick bite time and enables the watchdog for immediate SoC reset.
    pub fn restart(&self) {
        // SAFETY: `WDT_BASE + WDT_BITE_TIME_OFF` / `WDT_RST_OFF` trigger hardware SoC reset.
        unsafe {
            io::mmio_write32(self.base + WDT_BITE_TIME_OFF, 1);
            barrier::dsb_sy();
            io::mmio_write32(self.base + WDT_CTL_OFF, WDT_CTL_ENABLE);
            io::mmio_write32(self.base + WDT_RST_OFF, 1);
            barrier::dsb_sy();
        }
    }
}
