//! Board-supplied platform parameters and generic vendor-hook trait.

/// [`SdhciVendorOps::read_vendor_reg`] slot: DLL status.
pub const VENDOR_REG_DLL_STATUS: u32 = 0;
/// [`SdhciVendorOps::read_vendor_reg`] slot: vendor specific control.
pub const VENDOR_REG_VENDOR_SPEC: u32 = 1;
/// [`SdhciVendorOps::read_vendor_reg`] slot: power control status.
pub const VENDOR_REG_PWRCTL_STATUS: u32 = 2;

/// Generic vendor-specific register hook interface attached to an [`SdhciProfile`].
///
/// SoC vendor modules (such as Qualcomm `sdhci-msm`) implement this trait so
/// `sdhci-pltfm` and the core SDHCI driver remain vendor-neutral.
pub trait SdhciVendorOps: Sync {
    /// Reads vendor-specific `(vendor_spec, pwrctl_status, hc_mode)` diagnostics from `base`.
    ///
    /// # Safety
    /// If `base != 0`, `base` must map valid, aligned, readable vendor MMIO.
    unsafe fn snapshot_vendor(&self, base: usize) -> (u32, u32, u32) {
        let _ = base;
        (0, 0, 0)
    }

    /// Clears pending vendor power-control transition bits at `base`, returning updated status.
    ///
    /// # Safety
    /// If `base != 0`, `base` must map valid, aligned, read/write vendor MMIO.
    unsafe fn clear_pending_pwrctl(&self, base: usize) -> u32 {
        let _ = base;
        0
    }

    /// Reads an optional vendor diagnostic register selected by a vendor-defined `slot` ID.
    ///
    /// # Safety
    /// If `base != 0`, `base` must map valid, aligned, readable vendor MMIO.
    unsafe fn read_vendor_reg(&self, base: usize, slot: u32) -> Option<u32> {
        let _ = (base, slot);
        None
    }
}

/// Board configuration for [`super::sdhci::SdhciHost`] and its optional vendor extensions.
#[derive(Clone, Copy)]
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
    /// Optional vendor-specific SDHCI hook implementation.
    pub vendor_ops: Option<&'static dyn SdhciVendorOps>,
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
            vendor_ops: None,
        }
    }
}
