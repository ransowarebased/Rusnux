//! Verified hardware memory map for Redmi Note 8 (`ginkgo` / Qualcomm `SM6125` / `trinket`).
//!
//! Extracted directly from `..\devices\redminote8\work\stock_boot\dtb`
//! (DTB index 8: `qcom,trinket`, `msm-id = [0x18a, 0x10000]`, `pm6125 + pmi632`)
//! via `tools/re/parse_dtb.py` (`tools/re/ginkgo_dt_map.json`).

/// Reserved-memory region descriptor `(base, size, no_map, name)`.
#[derive(Clone, Copy, Debug)]
pub struct ReservedRegion {
    /// Physical start address of the reserved region in bytes.
    pub base: usize,
    /// Size of the reserved region in bytes.
    pub size: usize,
    /// Whether the DTB marks this region `no-map` (excluded from direct RAM mapping).
    pub no_map: bool,
    /// Node name from the stock DTB `/reserved-memory` table.
    pub name: &'static str,
}

// --- Interrupt controller (GICv3) ---
/// GICv3 Distributor (`GICD`) MMIO base address.
pub const GICD_BASE: usize = 0x0F20_0000;
/// GICv3 Distributor (`GICD`) MMIO window size in bytes.
pub const GICD_SIZE: usize = 0x0001_0000;
/// GICv3 Redistributor (`GICR`) region base address.
pub const GICR_BASE: usize = 0x0F30_0000;
/// GICv3 Redistributor (`GICR`) total MMIO window size in bytes.
pub const GICR_SIZE: usize = 0x0010_0000;
/// Per-PE GICv3 Redistributor frame stride in bytes (128 KiB).
pub const GICR_STRIDE: usize = 0x0002_0000;

// --- Timers ---
/// ARM architected timer frequency in Hz (19.2 MHz XO clock).
pub const ARCH_TIMER_FREQ_HZ: u32 = 19_200_000;
/// Memory-mapped generic timer (`qtimer`) base address.
pub const MEM_TIMER_BASE: usize = 0x0F12_0000;
/// Memory-mapped generic timer MMIO window size in bytes.
pub const MEM_TIMER_SIZE: usize = 0x0000_1000;
/// APSS watchdog timer MMIO base address.
pub const WDT_BASE: usize = 0x0F01_7000;

// --- Serial console (GENI SE UART / ttyMSM0) ---
/// Console GENI SE UART (`ttyMSM0`) MMIO base address.
pub const UART_CONSOLE_BASE: usize = 0x04A9_0000;
/// Console GENI SE UART MMIO window size in bytes.
pub const UART_CONSOLE_SIZE: usize = 0x0000_4000;
/// Console GENI SE UART SPI interrupt ID.
pub const UART_CONSOLE_SPI: u32 = 331;
/// High-speed GENI SE UART MMIO base address.
pub const UART_HS_BASE: usize = 0x04C9_0000;

// --- Storage (SDHCI eMMC / SD) ---
/// eMMC (`sdcc1`) SDHCI controller MMIO base address.
pub const SDHCI_EMMC_BASE: usize = 0x0474_4000;
/// eMMC (`sdcc1`) Command Queue Engine (CQE) MMIO base address.
pub const SDHCI_EMMC_CMDQ_BASE: usize = 0x0474_5000;
/// eMMC (`sdcc1`) Inline Crypto Engine (ICE) MMIO base address.
pub const SDHCI_EMMC_ICE_BASE: usize = 0x0474_8000;
/// eMMC (`sdcc1`) SPI interrupt ID.
pub const SDHCI_EMMC_SPI: u32 = 348;
/// MicroSD (`sdcc2`) SDHCI controller MMIO base address.
pub const SDHCI_SDCARD_BASE: usize = 0x0478_4000;
/// Verified SM6125 `sdcc1` GCC branch clock CBCR offsets relative to `GCC_BASE`.
pub const GCC_SDCC1_CBCR_OFFSETS: &[usize] = &[
    0x38004, // gcc_sdcc1_apps_clk
    0x38008, // gcc_sdcc1_ahb_clk
    0x3800C, // gcc_sdcc1_ice_core_clk
];

// --- CPU topology (DTB #8: 4x Kryo 260 Silver + 4x Kryo 260 Gold) ---
/// Verified CPU `MPIDR_EL1` affinity values from stock DTB `/cpus`.
pub const CPU_MPIDRS: &[u64] = &[0x0, 0x1, 0x2, 0x3, 0x100, 0x101, 0x102, 0x103];

// --- Display (MDSS / SDE / DSI / Continuous Splash) ---
/// MDSS MDP (SDE) core MMIO base address.
pub const MDSS_MDP_BASE: usize = 0x05E0_0000;
/// MDSS MDP MMIO window size in bytes.
pub const MDSS_MDP_SIZE: usize = 0x0008_4208;
/// MDSS MDP SPI interrupt ID.
pub const MDSS_MDP_SPI: u32 = 186;
/// MDSS VBIF MMIO base address.
pub const MDSS_VBIF_BASE: usize = 0x05EB_0000;
/// MDSS REGDMA MMIO base address.
pub const MDSS_REGDMA_BASE: usize = 0x05EA_C000;
/// Primary DSI controller (`dsi_ctrl0`) MMIO base address.
pub const DSI_CTRL0_BASE: usize = 0x05E9_4000;
/// Primary DSI PHY (`dsi_phy0`) MMIO base address.
pub const DSI_PHY0_BASE: usize = 0x05E9_4400;
/// Display Clock Controller (`dispcc`) MMIO base address.
pub const DISPCC_BASE: usize = 0x05F0_0000;

// --- GPU (Adreno 610 / KGSL / SMMU) ---
/// Adreno 610 (`kgsl-3d0`) MMIO base address.
pub const KGSL_3D0_BASE: usize = 0x0590_0000;
/// Adreno 610 (`kgsl-3d0`) MMIO window size in bytes.
pub const KGSL_3D0_SIZE: usize = 0x0009_0000;
/// Adreno 610 (`kgsl-3d0`) SPI interrupt ID.
pub const KGSL_3D0_SPI: u32 = 177;
/// GPU Clock Controller (`gpucc`) MMIO base address.
pub const KGSL_GPUPCC_BASE: usize = 0x0599_0000;
/// GPU SMMU register base address.
pub const KGSL_SMMU_BASE: usize = 0x059A_0000;
/// GPU SMMU Translation Control Unit (TCU) base address.
pub const KGSL_SMMU_TCU_BASE: usize = 0x059C_2000;
/// Application processor SMMU (`apps_smmu`) MMIO base address.
pub const APPS_SMMU_BASE: usize = 0x0C60_0000;
/// Application processor SMMU MMIO window size in bytes.
pub const APPS_SMMU_SIZE: usize = 0x0008_0000;
/// Application processor SMMU TCU base address.
pub const APPS_SMMU_TCU_BASE: usize = 0x0C78_2000;

// --- TrustZone / Crypto ---
/// QSEECOM device DMA region base address from DTB.
pub const QSEECOM_DEV_BASE: usize = 0x46D0_0000;
/// QSEECOM device DMA region size in bytes.
pub const QSEECOM_DEV_SIZE: usize = 0x0220_0000;
/// TrustZone diagnostic ring buffer base address in IMEM.
pub const TZ_LOG_BASE: usize = 0x0C12_5720;
/// TrustZone diagnostic ring buffer size in bytes.
pub const TZ_LOG_SIZE: usize = 0x0000_3000;
/// Qualcomm Crypto Engine (QCE) MMIO base address.
pub const QCE_BASE: usize = 0x01B2_0000;
/// Qualcomm Crypto Engine BAM DMA controller MMIO base address.
pub const QCE_BAM_BASE: usize = 0x01B0_4000;
/// Qualcomm Crypto Engine SPI interrupt ID.
pub const QCE_SPI: u32 = 247;
/// QFPROM fuse block MMIO base address.
pub const QFPROM_BASE: usize = 0x01B4_0000;

// --- Buses / Clocks / Reset / SPMI ---
/// Global Clock Controller (GCC) MMIO base address.
pub const GCC_BASE: usize = 0x0140_0000;
/// Top-Level Mode Multiplexer (TLMM) pin controller MMIO base address.
pub const TLMM_PINCTRL_BASE: usize = 0x0040_0000;
/// TLMM pin controller MMIO window size in bytes.
pub const TLMM_PINCTRL_SIZE: usize = 0x00C0_0000;
/// SPMI PMIC arbiter core MMIO base address.
pub const SPMI_CORE_BASE: usize = 0x01C4_0000;
/// SPMI PMIC arbiter channels MMIO base address.
pub const SPMI_CHNLS_BASE: usize = 0x01E0_0000;
/// SPMI PMIC arbiter observer channels MMIO base address.
pub const SPMI_OBSRVR_BASE: usize = 0x03E0_0000;
/// SPMI PMIC arbiter interrupt registers MMIO base address.
pub const SPMI_INTR_BASE: usize = 0x03F0_0000;
/// SPMI PMIC arbiter configuration MMIO base address.
pub const SPMI_CNFG_BASE: usize = 0x01C0_A000;
/// SPMI PMIC arbiter SPI interrupt ID.
pub const SPMI_SPI: u32 = 183;
/// `PS_HOLD` hardware reset register MMIO address.
pub const PSHOLD_BASE: usize = 0x0440_B000;
/// Internal shared memory (IMEM) base address.
pub const IMEM_BASE: usize = 0x0C12_5000;

// --- Physical buttons (verified from DTB #8, DTBO #14, and stock Image) ---
/// Verified SPMI PPID for PM6125 (`sid=0`) PON peripheral (`qcom,power-on@800`).
pub const PM6125_PON_PPID: u16 = 0x0008;
/// Verified `PON_INT_RT_STS` register offset (`qpnp_pon_input_dispatch` `@ 0xffffff8008a1512c`).
pub const PM6125_PON_INT_RT_STS_OFF: u8 = 0x10;
/// Verified `PON_INT_RT_STS` mask for `KPDPWR` (power button, `pon_type = 0`).
pub const PM6125_PON_KPDPWR_MASK: u8 = 0x01;
/// Verified `PON_INT_RT_STS` mask for `RESIN` (volume down, `pon_type = 1`).
pub const PM6125_PON_RESIN_MASK: u8 = 0x02;
/// Verified SPMI PPID for PM6125 (`sid=0`) GPIO5 (`pinctrl@c000` + `4 * 0x100` = `0xC400`, DTBO #14 `vol_up`).
pub const PM6125_VOL_UP_GPIO_PPID: u16 = 0x00C4;
/// Verified PMIC GPIO status register offset (`pmic_gpio_get` `@ 0xffffff800851a100`).
pub const PM6125_GPIO_STATUS_OFF: u8 = 0x10;
/// Verified PMIC GPIO status pin-level mask (active-low: `0` = pressed for `vol_up`).
pub const PM6125_GPIO_STATUS_VAL_MASK: u8 = 0x01;
/// Verified SM6125 SPMI Arbiter v5 `core` APID->PPID table offset and slot count.
pub const SPMI_CORE_APID_MAP_OFF: usize = 0x0900;
/// Maximum number of APID slots in the SM6125 SPMI `core` window (`(0x1100 - 0x0900) / 4`).
pub const SPMI_MAX_APIDS: usize = 512;

// --- Connectivity / USB / IPA ---
/// DWC3 USB controller MMIO base address.
pub const DWC3_USB_BASE: usize = 0x04E0_0000;
/// DWC3 USB controller SPI interrupt ID.
pub const DWC3_USB_SPI: u32 = 255;
/// GCC branch clock control register (CBCR) enable bit.
pub const GCC_CBCR_CLK_ENABLE: u32 = 1 << 0;
/// GCC `usb30_prim_bcr` block reset offset relative to [`GCC_BASE`].
pub const GCC_USB30_PRIM_BCR_OFFSET: usize = 0x1A000;
/// GCC `usb30_prim_gdsc` power-domain register offset relative to [`GCC_BASE`].
pub const GCC_USB30_PRIM_GDSC_OFFSET: usize = 0x1A004;
/// GCC `qusb2phy_prim_bcr` block reset offset relative to [`GCC_BASE`].
pub const GCC_QUSB2PHY_PRIM_BCR_OFFSET: usize = 0x1C000;
/// GDSC software-collapse request bit (clear to power on).
pub const GDSC_SW_COLLAPSE: u32 = 1 << 0;
/// GDSC power-on status bit (read-only).
pub const GDSC_PWR_ON: u32 = 1 << 31;
/// Verified SM6125 USB30 GCC branch clock CBCR offsets relative to `GCC_BASE`
/// (from `work/stock_boot/Image` `kallsyms`).
pub const GCC_USB30_CBCR_OFFSETS: &[usize] = &[
    0x1A010, // gcc_usb30_prim_master_clk
    0x1A014, // gcc_usb30_prim_sleep_clk
    0x1A018, // gcc_usb30_prim_mock_utmi_clk
    0x1A054, // gcc_usb3_prim_phy_com_aux_clk
    0x1A080, // gcc_sys_noc_usb3_prim_axi_clk
    0x1A084, // gcc_cfg_noc_usb3_prim_axi_clk
    0x1D008, // gcc_ahb2phy_usb_clk
];
/// IP Accelerator (IPA) MMIO base address.
pub const IPA_BASE: usize = 0x0580_0000;
/// Generic Software Interface (GSI) MMIO base address for IPA.
pub const GSI_BASE: usize = 0x0580_4000;
/// Integrated Connectivity Subsystem (`icnss`) WLAN MMIO base address.
pub const ICNSS_WLAN_BASE: usize = 0x0C80_0000;

// --- Audio DSP macros (DTBO #14) ---
/// Audio TX macro MMIO base address (from DTBO #14).
pub const TX_MACRO_BASE: usize = 0x0A46_0000;
/// Audio RX macro MMIO base address (from DTBO #14).
pub const RX_MACRO_BASE: usize = 0x0A44_0000;

// --- Key fixed reserved-memory ranges (DTB #8) ---
/// Qualcomm hypervisor (`hyp_region`) reserved physical base address.
pub const HYP_REGION_BASE: usize = 0x4570_0000;
/// Shared Memory (`smem`) reserved physical base address.
pub const SMEM_BASE: usize = 0x4600_0000;
/// Shared Memory (`smem`) reserved region size in bytes.
pub const SMEM_SIZE: usize = 0x0020_0000;
/// Continuous bootloader splash framebuffer (`cont_splash_region`) physical base address.
pub const CONT_SPLASH_BASE: usize = 0x5C00_0000;
/// Continuous splash framebuffer region size in bytes.
pub const CONT_SPLASH_SIZE: usize = 0x00F0_0000;
/// QSEECOM TZ shared region (`qseecom_region`) physical base address.
pub const QSEECOM_REGION_BASE: usize = 0x5E40_0000;
/// QSEECOM TZ shared region size in bytes.
pub const QSEECOM_REGION_SIZE: usize = 0x0140_0000;
/// Persistent `ramoops` crash/console buffer physical base address.
pub const RAMOOPS_BASE: usize = 0x6160_0000;
/// Persistent `ramoops` buffer size in bytes.
pub const RAMOOPS_SIZE: usize = 0x0040_0000;

/// Verified SM6125 (`ginkgo`) static reserved-memory table from stock DTB #8.
pub const RESERVED_MEMORY: &[ReservedRegion] = &[
    ReservedRegion { base: 0x4570_0000, size: 0x0060_0000, no_map: true,  name: "hyp_region" },
    ReservedRegion { base: 0x45E0_0000, size: 0x0014_0000, no_map: true,  name: "xbl_aop_mem" },
    ReservedRegion { base: 0x45FF_F000, size: 0x0000_1000, no_map: true,  name: "sec_apps_region" },
    ReservedRegion { base: 0x4600_0000, size: 0x0020_0000, no_map: true,  name: "smem" },
    ReservedRegion { base: 0x4620_0000, size: 0x02D0_0000, no_map: true,  name: "removed_region" },
    ReservedRegion { base: 0x4B00_0000, size: 0x07E0_0000, no_map: true,  name: "modem_region" },
    ReservedRegion { base: 0x52E0_0000, size: 0x0050_0000, no_map: true,  name: "pil_video_region" },
    ReservedRegion { base: 0x5330_0000, size: 0x0020_0000, no_map: true,  name: "wlan_msa_region" },
    ReservedRegion { base: 0x5350_0000, size: 0x01E0_0000, no_map: true,  name: "cdsp_regions" },
    ReservedRegion { base: 0x5530_0000, size: 0x0220_0000, no_map: true,  name: "pil_adsp_region" },
    ReservedRegion { base: 0x5750_0000, size: 0x0001_0000, no_map: true,  name: "ips_fw_region" },
    ReservedRegion { base: 0x5751_0000, size: 0x0000_5000, no_map: true,  name: "ipa_gsi_region" },
    ReservedRegion { base: 0x5751_5000, size: 0x0000_2000, no_map: true,  name: "gpu_region" },
    ReservedRegion { base: 0x5C00_0000, size: 0x00F0_0000, no_map: false, name: "cont_splash_region" },
    ReservedRegion { base: 0x5CF0_0000, size: 0x0010_0000, no_map: false, name: "dfps_data_region" },
    ReservedRegion { base: 0x5E40_0000, size: 0x0140_0000, no_map: true,  name: "qseecom_region" },
    ReservedRegion { base: 0x5F80_0000, size: 0x01E0_0000, no_map: true,  name: "cdsp_sec_regions" },
    ReservedRegion { base: 0x6160_0000, size: 0x0040_0000, no_map: false, name: "ramoops" },
];
