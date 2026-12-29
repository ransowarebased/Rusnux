//! ARM SMMU v2 / Qualcomm `qsmmuv500` context bank layout (`59a0000.kgsl-smmu`).

/// Standard ARM SMMU v2 context bank register offsets relative to CB base.
/// TODO(re): confirm Qualcomm `qsmmuv500` implementation-defined offsets on SM6125.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmmuContextBankRegs {
    /// System Control Register (`SMMU_CBn_SCTLR`).
    pub sctlr: u32,
    /// Auxiliary Control Register (`SMMU_CBn_ACTLR`).
    pub actlr: u32,
    /// Reserved register slot.
    pub _res0: u32,
    /// Transaction Resume Register (`SMMU_CBn_RESUME`).
    pub resume: u32,
    /// Translation Control Register 2 (`SMMU_CBn_TCR2`).
    pub tcr2: u32,
    /// Reserved register slots.
    pub _res1: [u32; 3],
    /// Translation Table Base Register 0 (`SMMU_CBn_TTBR0`).
    pub ttbr0: u64,
    /// Translation Table Base Register 1 (`SMMU_CBn_TTBR1`).
    pub ttbr1: u64,
    /// Translation Control Register (`SMMU_CBn_TCR`).
    pub tcr: u32,
    /// Context Identifier Register (`SMMU_CBn_CONTEXTIDR`).
    pub contextidr: u32,
    /// Memory Attribute Indirection Register 0 (`SMMU_CBn_MAIR0`).
    pub mair0: u32,
    /// Memory Attribute Indirection Register 1 (`SMMU_CBn_MAIR1`).
    pub mair1: u32,
    /// Reserved register slots.
    pub _res2: [u32; 8],
    /// Fault Status Register (`SMMU_CBn_FSR`).
    pub fsr: u32,
    /// Fault Status Restore Register (`SMMU_CBn_FSRRESTORE`).
    pub fsrrestore: u32,
    /// Fault Syndrome Register 0 (`SMMU_CBn_FSYNR0`).
    pub fsynr0: u32,
    /// Fault Syndrome Register 1 (`SMMU_CBn_FSYNR1`).
    pub fsynr1: u32,
    /// Fault Address Register (`SMMU_CBn_FAR`).
    pub far: u64,
}

/// Software state descriptor for a single SMMU context bank.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmmuContextBankState {
    /// Context bank index within the SMMU instance.
    pub bank_index: u8,
    /// Address space identifier programmed into the context bank.
    pub asid: u16,
    /// Stream ID routed to this context bank.
    pub stream_id: u16,
    /// Physical base address of the stage-1 TTBR0 translation table.
    pub ttbr0_phys: u64,
    /// Whether this context bank is currently enabled.
    pub enabled: bool,
}

/// Global SMMU descriptor for SM6125 GPU (`59a0000.kgsl-smmu`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmmuGlobalDesc {
    /// Physical base address of the SMMU register space.
    pub base_phys: u64,
    /// Number of implemented context banks.
    pub num_context_banks: u8,
    /// SMMU register page size in bytes.
    pub page_size: usize,
    /// Byte stride between consecutive context bank register pages.
    pub cb_stride: usize,
}

impl SmmuGlobalDesc {
    /// Returns the provisional SM6125 KGSL SMMU global descriptor.
    pub const fn kgsl_smmu_sm6125() -> Self {
        Self {
            base_phys: crate::kgsl::KGSL_SMMU_BASE,
            num_context_banks: 8, // TODO(re): confirm from `59a0000.kgsl-smmu` DTB node / IDR1
            page_size: 0x1000,
            cb_stride: 0x1000,
        }
    }

    /// Computes the placeholder physical base address for context bank `bank_index`.
    pub const fn context_bank_phys(&self, bank_index: u8) -> u64 {
        // In SMMU v2, CBs start at base + (num_pages * page_size); TODO(re): read IDR1.
        self.base_phys + 0x20000 + (bank_index as u64) * (self.cb_stride as u64)
    }
}
