//! Qualcomm register layout and board profiles.

use super::{SdhciHost, SdhciProfile, SdhciVendorOps};
use core::ptr::{read_volatile, write_volatile};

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

const VENDOR_REG_DLL_STATUS: u32 = 0;
const VENDOR_REG_VENDOR_SPEC: u32 = 1;
const VENDOR_REG_PWRCTL_STATUS: u32 = 2;

impl SdhciProfile {
    /// Bind a Qualcomm v5 eMMC host to its translated HC and CQHCI windows and SPI.
    pub const fn msm_v5_emmc(base: usize, queue: usize, spi_irq: u32) -> Self {
        Self {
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

impl SdhciHost {
    /// Creates a host at MMIO `base` with an attached static vendor hook implementation.
    ///
    /// # Safety
    /// If `base != 0`, `base` (covering both the standard SDHCI frame and every
    /// register accessed by `vendor_ops`) must map valid, aligned, read/write device
    /// MMIO for the lifetime of this host, with exclusive access.
    pub const unsafe fn with_vendor_profile(
        base: usize,
        vendor_ops: &'static dyn SdhciVendorOps,
    ) -> Self {
        // SAFETY: Forwarded from this function's `# Safety` contract.
        unsafe {
            Self::from_profile(SdhciProfile {
                base,
                sdhci_off: 0x000,
                cmdq_base: None,
                spi_irq: 0,
                default_rca: 1,
                high_capacity: true,
                reuse_bootloader_init: true,
                vendor_ops: Some(vendor_ops),
            })
        }
    }

    /// Installs or clears the vendor hook implementation.
    pub fn set_vendor_ops(&mut self, ops: Option<&'static dyn SdhciVendorOps>) {
        self.profile.vendor_ops = ops;
    }

    /// Returns the attached vendor hook implementation, if any.
    pub const fn vendor_ops(&self) -> Option<&'static dyn SdhciVendorOps> {
        self.profile.vendor_ops
    }

    /// Read the vendor `DLL_STATUS` register if a vendor hook is attached.
    pub fn read_vendor_dll_status(&self) -> Option<u32> {
        // SAFETY: Caller contract requires `self.profile.base` to map readable vendor MMIO.
        self.profile
            .vendor_ops
            .and_then(|ops| unsafe { ops.read_vendor_reg(self.profile.base, VENDOR_REG_DLL_STATUS) })
    }

    /// Read the vendor `VENDOR_SPEC` register if a vendor hook is attached.
    pub fn read_vendor_spec(&self) -> Option<u32> {
        // SAFETY: Caller contract requires `self.profile.base` to map readable vendor MMIO.
        self.profile
            .vendor_ops
            .and_then(|ops| unsafe { ops.read_vendor_reg(self.profile.base, VENDOR_REG_VENDOR_SPEC) })
    }

    /// Read the vendor `PWRCTL_STATUS` register if a vendor hook is attached.
    pub fn read_vendor_pwrctl_status(&self) -> Option<u32> {
        // SAFETY: Caller contract requires `self.profile.base` to map readable vendor MMIO.
        self.profile.vendor_ops.and_then(|ops| unsafe {
            ops.read_vendor_reg(self.profile.base, VENDOR_REG_PWRCTL_STATUS)
        })
    }
}
