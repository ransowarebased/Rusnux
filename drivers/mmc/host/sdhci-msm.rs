//! Qualcomm register layout and board profiles.

use super::{SdhciHost, SdhciProfile};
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
            vendor_regs: Some(SdhciMsmVendorRegs::v5_mci_removed()),
        }
    }
}

// Qualcomm `CORE_PWRCTL_STATUS` / `CTL` bits (`#125`).
const PWRCTL_BUS_OFF: u32 = 1 << 0;
const PWRCTL_BUS_ON: u32 = 1 << 1;
const PWRCTL_IO_LOW: u32 = 1 << 2;
const PWRCTL_IO_HIGH: u32 = 1 << 3;
const VENDOR_SPEC_IO_SIG_LOW: u32 = 1 << 16;

impl SdhciHost {
    /// Creates a host at MMIO `base` with an attached Qualcomm vendor register table.
    ///
    /// # Safety
    /// If `base != 0`, `base` (covering both the standard SDHCI frame and every
    /// offset in `vendor_profile`) must map valid, aligned, read/write device MMIO
    /// for the lifetime of this host, with exclusive access.
    pub const unsafe fn with_vendor_profile(
        base: usize,
        vendor_profile: SdhciMsmVendorRegs,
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
                vendor_regs: Some(vendor_profile),
            })
        }
    }

    /// Installs or clears the Qualcomm vendor register offset table.
    pub fn set_vendor_profile(&mut self, profile: Option<SdhciMsmVendorRegs>) {
        self.profile.vendor_regs = profile;
    }

    /// Returns the attached vendor register offset table, if any.
    pub const fn vendor_profile(&self) -> Option<&SdhciMsmVendorRegs> {
        self.profile.vendor_regs.as_ref()
    }

    #[inline]
    fn read32_abs(&self, off: usize) -> u32 {
        // SAFETY: Caller contract requires `self.profile.base + off` to map readable, aligned controller MMIO.
        unsafe { read_volatile((self.profile.base + off) as *const u32) }
    }

    /// Read the vendor `DLL_STATUS` register if a vendor profile is attached.
    pub fn read_vendor_dll_status(&self) -> Option<u32> {
        self.profile
            .vendor_regs
            .map(|p| self.read32_abs(p.dll_status))
    }

    /// Read the vendor `VENDOR_SPEC` register if a vendor profile is attached.
    pub fn read_vendor_spec(&self) -> Option<u32> {
        self.profile
            .vendor_regs
            .map(|p| self.read32_abs(p.vendor_spec))
    }

    /// Read the vendor `PWRCTL_STATUS` register if a vendor profile is attached.
    pub fn read_vendor_pwrctl_status(&self) -> Option<u32> {
        self.profile
            .vendor_regs
            .map(|p| self.read32_abs(p.pwrctl_status))
    }

    pub(super) fn snapshot_vendor(&mut self) {
        if let Some(p) = self.profile.vendor_regs {
            self.diag.vendor_spec = self.read32_abs(p.vendor_spec);
            self.diag.pwrctl_status = self.read32_abs(p.pwrctl_status);
            self.diag.hc_mode = self.read32_abs(p.hc_mode);
        }
    }

    /// Clear any pending `CORE_PWRCTL_STATUS` transition bits before issuing
    /// commands (`#125`). Leaves untouched when `0x240 == 0`.
    pub(super) fn clear_pending_pwrctl(&mut self) {
        if let Some(p) = self.profile.vendor_regs {
            let st = self.read32_abs(p.pwrctl_status);
            self.diag.pwrctl_status = st;
            if st == 0 {
                return;
            }
            // SAFETY: Caller contract requires `self.profile.base + p.pwrctl_clear` to map writable, aligned vendor MMIO.
            unsafe { write_volatile((self.profile.base + p.pwrctl_clear) as *mut u32, st) };
            let mut ctl = 0u32;
            if (st & PWRCTL_BUS_OFF) != 0 {
                ctl |= PWRCTL_BUS_OFF;
            }
            if (st & PWRCTL_BUS_ON) != 0 {
                ctl |= PWRCTL_BUS_ON;
            }
            if (st & PWRCTL_IO_LOW) != 0 {
                let vs = self.read32_abs(p.vendor_spec);
                // SAFETY: Caller contract requires `self.profile.base + p.vendor_spec` to map writable, aligned vendor MMIO.
                unsafe {
                    write_volatile(
                        (self.profile.base + p.vendor_spec) as *mut u32,
                        vs | VENDOR_SPEC_IO_SIG_LOW,
                    )
                };
            }
            if (st & PWRCTL_IO_HIGH) != 0 {
                ctl |= PWRCTL_IO_HIGH;
            }
            if ctl != 0 {
                // SAFETY: Caller contract requires `self.profile.base + p.pwrctl_ctl` to map writable, aligned vendor MMIO.
                unsafe { write_volatile((self.profile.base + p.pwrctl_ctl) as *mut u32, ctl) };
            }
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            self.diag.pwrctl_status = self.read32_abs(p.pwrctl_status);
        }
    }
}
