//! Qualcomm SDHCI (`sdhci-msm`) register layout and host profile.

use core::ptr::{read_volatile, write_volatile};
use rusnux_drv_storage::{
    SdhciProfile, SdhciVendorOps, VENDOR_REG_DLL_STATUS, VENDOR_REG_PWRCTL_STATUS,
    VENDOR_REG_VENDOR_SPEC,
};

/// Verified `sdhci_msm_offset_mci_removed` (v5) profile extracted from SM6125 / `ginkgo`
/// `work/stock_boot/Image` (`Documentation/re-ida-findings.md` & `@dt-re` #110).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdhciMsmVendorRegs {
    /// Offset of `CORE_DDR_CONFIG`.
    pub ddr_config: usize,
    /// Offset of `CORE_DLL_CONFIG`.
    pub dll_config: usize,
    /// Offset of `CORE_DLL_STATUS`.
    pub dll_status: usize,
    /// Offset of `CORE_VENDOR_SPEC`.
    pub vendor_spec: usize,
    /// Offset of `CORE_VENDOR_SPEC_FUNC2`.
    pub vendor_spec_func2: usize,
    /// Offset of `CORE_VENDOR_SPEC_CAPABILITIES0`.
    pub capabilities0: usize,
    /// Offset of `CORE_PWRCTL_STATUS`.
    pub pwrctl_status: usize,
    /// Offset of `CORE_PWRCTL_MASK`.
    pub pwrctl_mask: usize,
    /// Offset of `CORE_PWRCTL_CLEAR`.
    pub pwrctl_clear: usize,
    /// Offset of `CORE_PWRCTL_CTL`.
    pub pwrctl_ctl: usize,
    /// Offset of `CORE_VENDOR_SPEC3`.
    pub vendor_spec3: usize,
    /// Offset of `CORE_DLL_CONFIG_2`.
    pub dll_config_2: usize,
    /// Offset of `CORE_DLL_CONFIG_3`.
    pub dll_config_3: usize,
    /// Offset of `CORE_MCI_VERSION`.
    pub mci_version: usize,
    /// Offset of `CORE_CORE_GENERICS`.
    pub core_generics: usize,
    /// Offset of `CORE_HC_MODE`.
    pub hc_mode: usize,
    /// Offset of `CORE_DDR_CONFIG_2`.
    pub ddr_config_2: usize,
}

impl SdhciMsmVendorRegs {
    /// Verified `sdhci_msm_offset_mci_removed` (v5) profile (`@dt-re` #110).
    /// Standard SDHCI registers sit at `+0x000..+0x0FF`; vendor regs at `+0x200..+0x388`.
    pub const fn v5_mci_removed() -> Self {
        Self {
            ddr_config: 0x000,
            dll_config: 0x200,
            dll_status: 0x208,
            vendor_spec: 0x20C,
            vendor_spec_func2: 0x210,
            capabilities0: 0x21C,
            pwrctl_status: 0x240,
            pwrctl_mask: 0x244,
            pwrctl_clear: 0x248,
            pwrctl_ctl: 0x24C,
            vendor_spec3: 0x250,
            dll_config_2: 0x254,
            dll_config_3: 0x258,
            mci_version: 0x320,
            core_generics: 0x32C,
            hc_mode: 0x35C,
            ddr_config_2: 0x388,
        }
    }
}

/// Static Qualcomm v5 MCI-removed register layout implementing [`SdhciVendorOps`].
pub static MSM_V5_VENDOR_REGS: SdhciMsmVendorRegs = SdhciMsmVendorRegs::v5_mci_removed();

/// Bind a Qualcomm v5 eMMC host to its translated HC and CQHCI windows and SPI.
pub const fn msm_v5_emmc(base: usize, queue: usize, spi_irq: u32) -> SdhciProfile {
    SdhciProfile {
        base,
        sdhci_off: 0,
        cmdq_base: Some(queue),
        spi_irq,
        default_rca: 1,
        high_capacity: true,
        reuse_bootloader_init: true,
        vendor_ops: Some(&MSM_V5_VENDOR_REGS),
    }
}

// Qualcomm `CORE_PWRCTL_STATUS` / `CTL` bits (`#125`).
const PWRCTL_BUS_OFF: u32 = 1 << 0;
const PWRCTL_BUS_ON: u32 = 1 << 1;
const PWRCTL_IO_LOW: u32 = 1 << 2;
const PWRCTL_IO_HIGH: u32 = 1 << 3;
const VENDOR_SPEC_IO_SIG_LOW: u32 = 1 << 16;

impl SdhciVendorOps for SdhciMsmVendorRegs {
    unsafe fn snapshot_vendor(&self, base: usize) -> (u32, u32, u32) {
        // SAFETY: Forwarded from `SdhciVendorOps::snapshot_vendor`.
        unsafe {
            (
                read_volatile((base + self.vendor_spec) as *const u32),
                read_volatile((base + self.pwrctl_status) as *const u32),
                read_volatile((base + self.hc_mode) as *const u32),
            )
        }
    }

    unsafe fn clear_pending_pwrctl(&self, base: usize) -> u32 {
        // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
        let st = unsafe { read_volatile((base + self.pwrctl_status) as *const u32) };
        if st == 0 {
            return 0;
        }
        // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
        unsafe { write_volatile((base + self.pwrctl_clear) as *mut u32, st) };
        let mut ctl = 0u32;
        if (st & PWRCTL_BUS_OFF) != 0 {
            ctl |= PWRCTL_BUS_OFF;
        }
        if (st & PWRCTL_BUS_ON) != 0 {
            ctl |= PWRCTL_BUS_ON;
        }
        if (st & PWRCTL_IO_LOW) != 0 {
            // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
            let vs = unsafe { read_volatile((base + self.vendor_spec) as *const u32) };
            // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
            unsafe {
                write_volatile(
                    (base + self.vendor_spec) as *mut u32,
                    vs | VENDOR_SPEC_IO_SIG_LOW,
                )
            };
        }
        if (st & PWRCTL_IO_HIGH) != 0 {
            ctl |= PWRCTL_IO_HIGH;
        }
        if ctl != 0 {
            // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
            unsafe { write_volatile((base + self.pwrctl_ctl) as *mut u32, ctl) };
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        // SAFETY: Forwarded from `SdhciVendorOps::clear_pending_pwrctl`.
        unsafe { read_volatile((base + self.pwrctl_status) as *const u32) }
    }

    unsafe fn read_vendor_reg(&self, base: usize, slot: u32) -> Option<u32> {
        let off = match slot {
            VENDOR_REG_DLL_STATUS => self.dll_status,
            VENDOR_REG_VENDOR_SPEC => self.vendor_spec,
            VENDOR_REG_PWRCTL_STATUS => self.pwrctl_status,
            _ => return None,
        };
        // SAFETY: Forwarded from `SdhciVendorOps::read_vendor_reg`.
        Some(unsafe { read_volatile((base + off) as *const u32) })
    }
}

/// Checks that the Qualcomm host profile preserves the caller-supplied resources.
pub fn selftest_sdhci_msm() -> bool {
    // Synthetic addresses. No MMIO is touched.
    let profile = msm_v5_emmc(0x1000, 0x3000, 37);
    profile.base == 0x1000
        && profile.cmdq_base == Some(0x3000)
        && profile.spi_irq == 37
        && profile.reuse_bootloader_init
        && profile.vendor_ops.is_some()
}
