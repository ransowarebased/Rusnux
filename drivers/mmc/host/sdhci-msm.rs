//! Qualcomm register layout and board profiles.

/// Confirmed SM6125 / `ginkgo` eMMC controller base (`ro.boot.bootdevice=4744000.sdhci`).
pub const SM6125_SDHCI_BASE: usize = 0x0474_4000;

/// Confirmed SM6125 / `ginkgo` eMMC CMDQ (`CQE`) register base (DTB #8 / `#125`).
pub const SM6125_SDHCI_CMDQ_BASE: usize = 0x0474_5000;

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

/// Confirmed SM6125 / `ginkgo` eMMC host controller SPI IRQ (DTB #8).
pub const SM6125_SDHCI_SPI_IRQ: u32 = 348;

/// Board/SoC-supplied controller profile keeping [`super::SdhciHost`] completely
/// generic across SoCs and OEMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SdhciProfile {
    /// Physical/MMIO base address of the controller aperture (`0` disables MMIO).
    pub base: usize,
    /// Offset from `base` to standard SDHCI register frame (`0x000` for MCI-removed v5).
    pub sdhci_off: usize,
    /// Optional Command Queueing Engine (`CQE`) MMIO base (disabled before PIO reads).
    pub cmdq_base: Option<usize>,
    /// GIC SPI interrupt number assigned to the host controller.
    pub spi_irq: u32,
    /// Default relative card address (`RCA`) used during card selection and probing.
    pub default_rca: u16,
    /// Whether the card uses block-addressed (high-capacity) LBA arguments.
    pub high_capacity: bool,
    /// When `true`, attempt to reuse bootloader-initialized clocks and card state.
    pub reuse_bootloader_init: bool,
    /// Optional Qualcomm vendor register offset table.
    pub vendor_regs: Option<SdhciMsmVendorRegs>,
}

impl SdhciProfile {
    /// Verified SM6125 / `ginkgo` eMMC (`4744000.sdhci` / `sdhc_1`, `qcom,sdhci-msm-v5`).
    ///
    /// Verified via `@dt-re` #110 & #125 (DTB #8 + DTBO #14 + `work/stock_boot/Image`):
    /// - `hc_mem = 0x0474_4000` (`0x1000`), `cmdq_mem = 0x0474_5000`, `cmdq_ice = 0x0474_8000`
    /// - `hc_irq` = SPI 348, `pwr_irq` = SPI 352, 8-bit nonremovable
    /// - `GCC_BASE (0x0140_0000)` CBCRs: `sdcc1_apps=0x38004`, `sdcc1_ahb=0x38008`, `sdcc1_ice=0x3800C`
    /// - No `sdcc1` BCR reset; ABL leaves eMMC initialized & clocked (`reuse_bootloader_init = true`).
    pub const fn sm6125_emmc() -> Self {
        Self {
            base: SM6125_SDHCI_BASE,
            sdhci_off: 0x000,
            cmdq_base: Some(SM6125_SDHCI_CMDQ_BASE),
            spi_irq: SM6125_SDHCI_SPI_IRQ,
            default_rca: 1,
            high_capacity: true,
            reuse_bootloader_init: true,
            vendor_regs: Some(SdhciMsmVendorRegs::v5_mci_removed()),
        }
    }

    /// Creates a generic standard-SDHCI profile without vendor extensions or CQE base.
    pub const fn generic_mmio(base: usize, spi_irq: u32) -> Self {
        Self {
            base,
            sdhci_off: 0x000,
            cmdq_base: None,
            spi_irq,
            default_rca: 1,
            high_capacity: true,
            reuse_bootloader_init: true,
            vendor_regs: None,
        }
    }
}
