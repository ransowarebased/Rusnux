//! Board-supplied platform parameters.

use super::SdhciMsmVendorRegs;

/// Board configuration for [`super::SdhciHost`] and its optional vendor extensions.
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
