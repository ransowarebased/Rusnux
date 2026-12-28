//! Qualcomm IPA (IP Accelerator) / GSI hardware descriptors for SM6125 (`ginkgo`).

/// Verified SM6125 IPA register window base from DTB #8 (`Documentation/ginkgo-dt-map.md`).
pub const IPA_MMIO_BASE: u64 = 0x0580_0000;
/// Verified SM6125 IPA register window size in bytes.
pub const IPA_MMIO_SIZE: u64 = 0x0003_4000;
/// Verified SM6125 GSI register window base from DTB #8 (`Documentation/ginkgo-dt-map.md`).
pub const GSI_MMIO_BASE: u64 = 0x0580_4000;
/// Verified SM6125 GSI register window size in bytes.
pub const GSI_MMIO_SIZE: u64 = 0x0002_c000;
/// Verified SM6125 IPA firmware reserved-memory base from DTB #8.
pub const IPS_FW_REGION_BASE: u64 = 0x5750_0000;
/// Verified SM6125 IPA firmware reserved-memory size in bytes.
pub const IPS_FW_REGION_SIZE: u64 = 0x0001_0000;
/// Verified SM6125 IPA/GSI shared reserved-memory base from DTB #8.
pub const IPA_GSI_REGION_BASE: u64 = 0x5751_0000;
/// Verified SM6125 IPA/GSI shared reserved-memory size in bytes.
pub const IPA_GSI_REGION_SIZE: u64 = 0x0000_5000;

/// Lifecycle state of a Generic Software Interface (GSI) transfer channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GsiChannelState {
    /// Channel slot has not been allocated in GSI hardware.
    NotAllocated,
    /// Channel resources are allocated but transfers are not active.
    Allocated,
    /// Channel is started and processing transfer ring elements.
    Started,
    /// Channel has been stopped without releasing its allocation.
    Stopped,
    /// Channel encountered a hardware or protocol error.
    Error,
}

/// Static/runtime descriptor for one GSI DMA transfer channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GsiChannelDesc {
    /// Hardware GSI channel identifier.
    pub channel_id: u8,
    /// Associated GSI event ring identifier.
    pub event_ring_id: u8,
    /// Physical base address of the transfer ring buffer.
    pub ring_phys: u64,
    /// Number of transfer ring elements.
    pub ring_len_elems: u16,
    /// Current channel lifecycle state.
    pub state: GsiChannelState,
    /// `true` for host-to-IPA transmit channels, `false` for receive channels.
    pub is_tx: bool,
}

/// Platform descriptor for SM6125 IPA/GSI hardware and SMMU domains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpaHwDesc {
    /// Physical base address of the IPA MMIO register block.
    pub ipa_mmio_base: u64,
    /// Physical base address of the GSI MMIO register block.
    pub gsi_mmio_base: u64,
    /// Physical base address of the IPA firmware reserved-memory region.
    pub fw_region_base: u64,
    /// Physical base address of the IPA/GSI reserved-memory region.
    pub gsi_region_base: u64,
    /// Size of the IPA firmware reserved-memory region in bytes.
    pub fw_region_size: u64,
    /// Size of the IPA/GSI reserved-memory region in bytes.
    pub gsi_region_size: u64,
}

impl IpaHwDesc {
    /// Returns the verified SM6125 (`ginkgo`) IPA/GSI hardware descriptor from DTB #8.
    pub const fn sm6125_ginkgo() -> Self {
        Self {
            ipa_mmio_base: IPA_MMIO_BASE,
            gsi_mmio_base: GSI_MMIO_BASE,
            fw_region_base: IPS_FW_REGION_BASE,
            gsi_region_base: IPA_GSI_REGION_BASE,
            fw_region_size: IPS_FW_REGION_SIZE,
            gsi_region_size: IPA_GSI_REGION_SIZE,
        }
    }
}
