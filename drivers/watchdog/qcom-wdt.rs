//! Qualcomm APSS watchdog, with the 20-bit counters used by SM6125.
//! The board supplies a validated MMIO window from the firmware tree.

use rusnux_arch_aarch64::{barrier, io};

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

pub(super) struct QcomWdt {
    base: usize,
}

impl QcomWdt {
    /// # Safety
    /// The APSS watchdog register window must remain mapped and accessible.
    pub(super) unsafe fn new(base: usize) -> Self {
        Self { base }
    }

    pub(super) fn arm(&self, bark_secs: u32, bite_secs: u32) {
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

    pub(super) fn pet(&self) {
        // SAFETY: `WDT_BASE + WDT_RST_OFF` is the verified watchdog reset/pet register.
        unsafe {
            io::mmio_write32(self.base + WDT_RST_OFF, 1);
            barrier::dsb_sy();
        }
    }

    pub(super) fn read(&self) -> (u32, u32, u32, u32) {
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

    pub(super) fn restart(&self) {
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
