//! AArch64 4 KiB granule MMU & translation-table builder.
//!
//! Supports both 3-level (`VA_BITS = 39`) and 4-level (`VA_BITS = 48`) page
//! tables. Does NOT enable the MMU automatically during early boot — platforms
//! explicitly invoke [`enable_mmu_el1`].

use core::arch::asm;
use crate::irqflags::{disable_all_exceptions, restore_daif};
use crate::{barrier, cacheflush, sysreg, tlbflush};

/// 4 KiB translation granule.
pub const PAGE_SIZE: usize = 4096;
/// Bit shift corresponding to [`PAGE_SIZE`] (`log2(4096) = 12`).
pub const PAGE_SHIFT: usize = 12;
/// Exclusive upper bound of the canonical user virtual address space (`VA_BITS = 39`).
pub const USER_VA_LIMIT: usize = 1usize << 39;
/// 2 MiB L2 block mapping size.
pub const BLOCK_2M: usize = 2 * 1024 * 1024;
/// 1 GiB L1 block mapping size.
pub const BLOCK_1G: usize = 1024 * 1024 * 1024;
/// Number of 64-bit descriptors per 4 KiB translation table.
pub const ENTRIES_PER_TABLE: usize = 512;

/// `MAIR_EL1` attribute slot index for Device-nGnRnE memory.
pub const MAIR_IDX_DEVICE_NGNRNE: u64 = 0;
/// `MAIR_EL1` attribute slot index for Normal Non-Cacheable memory.
pub const MAIR_IDX_NORMAL_NC: u64 = 1;
/// `MAIR_EL1` attribute slot index for Normal Write-Back memory.
pub const MAIR_IDX_NORMAL_WB: u64 = 2;

/// Recommended `MAIR_EL1` value matching the attribute indices above:
/// - Attr0 (bits `[7:0]`): Device-nGnRnE (`0x00`)
/// - Attr1 (bits `[15:8]`): Normal Inner/Outer Non-Cacheable (`0x44`)
/// - Attr2 (bits `[23:16]`): Normal Inner/Outer Write-Back RW-Allocate (`0xFF`)
pub const MAIR_DEFAULT: u64 = (0x44 << 8) | (0xFF << 16);

const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE_OR_PAGE: u64 = 1 << 1;
const DESC_ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

const ATTR_AF: u64 = 1 << 10;
const ATTR_NG: u64 = 1 << 11;
const ATTR_UXN: u64 = 1 << 54;
const ATTR_PXN: u64 = 1 << 53;

// AP[2:1]
const AP_RW_EL1: u64 = 0b00 << 6;
const AP_RW_ALL: u64 = 0b01 << 6;
const AP_RO_EL1: u64 = 0b10 << 6;
const AP_RO_ALL: u64 = 0b11 << 6;

// SH[1:0]
const SH_NON_SHAREABLE: u64 = 0b00 << 8;
const SH_OUTER: u64 = 0b10 << 8;
const SH_INNER: u64 = 0b11 << 8;

/// Memory caching type mapped to `MAIR_EL1` slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemAttr {
    /// Device-nGnRnE (MMIO peripherals, GIC, UART, SDHCI, KGSL).
    Device,
    /// Normal Non-Cacheable (DMA buffers, framebuffer write-combine-safe).
    NormalNc,
    /// Normal Write-Back Inner-Shareable (RAM, kernel text/data).
    NormalWb,
}

impl MemAttr {
    /// Returns the `MAIR_EL1` slot index matching [`MAIR_DEFAULT`].
    pub const fn mair_index(self) -> u64 {
        match self {
            Self::Device => MAIR_IDX_DEVICE_NGNRNE,
            Self::NormalNc => MAIR_IDX_NORMAL_NC,
            Self::NormalWb => MAIR_IDX_NORMAL_WB,
        }
    }

    /// Returns the default `SH[1:0]` shareability descriptor bits for this attribute.
    pub const fn default_shareability(self) -> u64 {
        match self {
            Self::Device => SH_OUTER,
            Self::NormalNc => SH_NON_SHAREABLE,
            Self::NormalWb => SH_INNER,
        }
    }
}

/// High-level mapping permissions and memory attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFlags {
    /// Permits writes at the configured privilege level.
    pub writable: bool,
    /// Permits instruction fetch at the configured privilege level.
    pub executable: bool,
    /// Grants EL0 (userspace) access when `true`; EL1-only when `false`.
    pub user: bool,
    /// Marks the TLB entry global (`nG = 0`) when `true`; ASID-tagged when `false`.
    pub global: bool,
    /// Memory type mapped to a `MAIR_EL1` attribute slot.
    pub attr: MemAttr,
}

impl PageFlags {
    /// Normal write-back EL1 read/write/execute flags (used for early bring-up).
    pub const fn kernel_rwx() -> Self {
        Self {
            writable: true,
            executable: true,
            user: false,
            global: true,
            attr: MemAttr::NormalWb,
        }
    }

    /// Normal write-back EL1 read/write, non-executable flags.
    pub const fn kernel_rw() -> Self {
        Self {
            writable: true,
            executable: false,
            user: false,
            global: true,
            attr: MemAttr::NormalWb,
        }
    }

    /// Normal write-back EL1 read-only, executable flags.
    pub const fn kernel_rx() -> Self {
        Self {
            writable: false,
            executable: true,
            user: false,
            global: true,
            attr: MemAttr::NormalWb,
        }
    }

    /// Normal write-back EL1 read-only, non-executable flags.
    pub const fn kernel_ro() -> Self {
        Self {
            writable: false,
            executable: false,
            user: false,
            global: true,
            attr: MemAttr::NormalWb,
        }
    }

    /// Device-nGnRnE EL1 read/write, non-executable flags for MMIO regions.
    pub const fn mmio() -> Self {
        Self {
            writable: true,
            executable: false,
            user: false,
            global: true,
            attr: MemAttr::Device,
        }
    }

    /// Normal Non-Cacheable EL1 read/write, non-executable flags for DMA/splash buffers.
    pub const fn normal_nc() -> Self {
        Self {
            writable: true,
            executable: false,
            user: false,
            global: true,
            attr: MemAttr::NormalNc,
        }
    }

    /// Normal write-back non-global EL0 read-only, executable flags (`PXN = 1`).
    pub const fn user_rx() -> Self {
        Self {
            writable: false,
            executable: true,
            user: true,
            global: false,
            attr: MemAttr::NormalWb,
        }
    }

    /// Normal write-back non-global EL0 read-only, non-executable flags.
    pub const fn user_ro() -> Self {
        Self {
            writable: false,
            executable: false,
            user: true,
            global: false,
            attr: MemAttr::NormalWb,
        }
    }

    /// Normal write-back non-global EL0 read/write, non-executable flags.
    pub const fn user_rw() -> Self {
        Self {
            writable: true,
            executable: false,
            user: true,
            global: false,
            attr: MemAttr::NormalWb,
        }
    }

    /// Normal write-back non-global EL0 read/write/execute flags (`PXN = 1`).
    pub const fn user_rwx() -> Self {
        Self {
            writable: true,
            executable: true,
            user: true,
            global: false,
            attr: MemAttr::NormalWb,
        }
    }

    /// Encodes permissions, shareability, `AF`, `nG`, and `PXN`/`UXN` bits for a descriptor.
    pub const fn encode_attrs(self) -> u64 {
        let ap = match (self.user, self.writable) {
            (false, true) => AP_RW_EL1,
            (false, false) => AP_RO_EL1,
            (true, true) => AP_RW_ALL,
            (true, false) => AP_RO_ALL,
        };
        let xn = if self.executable {
            if self.user {
                ATTR_PXN
            } else {
                ATTR_UXN
            }
        } else {
            ATTR_PXN | ATTR_UXN
        };
        let ng = if self.global { 0 } else { ATTR_NG };
        (self.attr.mair_index() << 2)
            | ap
            | self.attr.default_shareability()
            | ATTR_AF
            | ng
            | xn
    }
}

/// A single 64-bit AArch64 VMSAv8-64 translation table descriptor.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageDesc(pub u64);

impl PageDesc {
    /// Returns an invalid (unmapped) descriptor (`0`).
    pub const fn invalid() -> Self {
        Self(0)
    }

    /// Creates a table descriptor pointing to the next-level table at `next_table_pa`.
    pub const fn table(next_table_pa: usize) -> Self {
        Self(((next_table_pa as u64) & DESC_ADDR_MASK) | DESC_TABLE_OR_PAGE | DESC_VALID)
    }

    /// Creates a 1 GiB (L1) or 2 MiB (L2) block descriptor mapping `pa` with `flags`.
    pub const fn block(pa: usize, flags: PageFlags) -> Self {
        Self(((pa as u64) & DESC_ADDR_MASK) | flags.encode_attrs() | DESC_VALID)
    }

    /// Creates a 4 KiB (L3) page descriptor mapping `pa` with `flags`.
    pub const fn page(pa: usize, flags: PageFlags) -> Self {
        Self(((pa as u64) & DESC_ADDR_MASK) | flags.encode_attrs() | DESC_TABLE_OR_PAGE | DESC_VALID)
    }

    /// Returns `true` if the valid bit (bit 0) is set.
    pub const fn is_valid(self) -> bool {
        (self.0 & DESC_VALID) != 0
    }

    /// Returns `true` if bits `[1:0]` equal `0b11` (table descriptor at L0–L2, page at L3).
    pub const fn is_table(self) -> bool {
        (self.0 & (DESC_VALID | DESC_TABLE_OR_PAGE)) == (DESC_VALID | DESC_TABLE_OR_PAGE)
    }

    /// Extracts the 4 KiB-aligned output physical address field (`bits [47:12]`).
    pub const fn addr(self) -> usize {
        (self.0 & DESC_ADDR_MASK) as usize
    }
}

/// A single 4 KiB-aligned page table containing 512 descriptors.
#[repr(C, align(4096))]
pub struct TranslationTable {
    /// Array of 512 VMSAv8-64 translation table descriptors.
    pub entries: [PageDesc; ENTRIES_PER_TABLE],
}

impl TranslationTable {
    /// Creates a table filled with invalid descriptors.
    pub const fn empty() -> Self {
        Self {
            entries: [PageDesc::invalid(); ENTRIES_PER_TABLE],
        }
    }

    /// Clears all 512 entries to invalid (`0`).
    pub fn zero(&mut self) {
        for e in self.entries.iter_mut() {
            *e = PageDesc::invalid();
        }
    }
}

/// Supported virtual address widths with 4 KiB granule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaBits {
    /// 3-level page tables (L1 → L2 → L3), 512 GiB VA space.
    Bits39 = 39,
    /// 4-level page tables (L0 → L1 → L2 → L3), 256 TiB VA space.
    Bits48 = 48,
}

impl VaBits {
    /// Computes the `TCR_EL1.T0SZ`/`T1SZ` field value (`64 - va_bits`).
    pub const fn tsz(self) -> u64 {
        (64 - self as u64) & 0x3f
    }
}

/// Builds a `TCR_EL1` value for 4 KiB granule, Inner-Shareable WB table walks.
pub const fn build_tcr_el1(va_bits: VaBits, pa_bits: u8) -> u64 {
    let tsz = va_bits.tsz();
    let ips = sysreg::ips_from_pa_bits(pa_bits);
    // T0SZ, IRGN0=WBWA, ORGN0=WBWA, SH0=IS, TG0=4K (0b00 in bits [15:14]).
    let ttbr0 = tsz | (0b01 << 8) | (0b01 << 10) | (0b11 << 12);
    // T1SZ, IRGN1=WBWA, ORGN1=WBWA, SH1=IS, TG1=4K (0b10)
    let ttbr1 = (tsz << 16) | (0b01 << 24) | (0b01 << 26) | (0b11 << 28) | (0b10 << 30);
    ttbr0 | ttbr1 | (ips << 32)
}

/// Error returned by [`PageTableBuilder`] mapping operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmuError {
    /// The supplied [`PageTableAllocator`] returned `None`.
    OutOfTableMemory,
    /// Virtual address, physical address, or size did not meet required alignment.
    UnalignedAddress,
    /// Virtual address exceeds the configured [`VaBits`] range.
    AddressOutOfRange,
    /// An existing block mapping occupies an entry where a next-level table is required.
    ConflictWithBlock,
}

/// Callback allocator supplying zeroed 4 KiB-aligned page tables.
pub trait PageTableAllocator {
    /// Allocates a 4 KiB-aligned [`TranslationTable`] reachable at its physical address.
    fn alloc_table(&mut self) -> Option<*mut TranslationTable>;
}

/// Incremental builder for AArch64 4 KiB-granule translation tables.
pub struct PageTableBuilder<'a, A: PageTableAllocator> {
    root: *mut TranslationTable,
    va_bits: VaBits,
    alloc: &'a mut A,
}

impl<'a, A: PageTableAllocator> PageTableBuilder<'a, A> {
    /// # Safety
    /// `root` must point to a valid, uniquely owned, zeroed 4 KiB-aligned table
    /// reachable at its physical address (identity-mapped during build).
    pub unsafe fn new(
        root: *mut TranslationTable,
        va_bits: VaBits,
        alloc: &'a mut A,
    ) -> Self {
        Self {
            root,
            va_bits,
            alloc,
        }
    }

    fn max_va(&self) -> usize {
        match self.va_bits {
            VaBits::Bits39 => 1usize << 39,
            VaBits::Bits48 => 1usize << 48,
        }
    }

    fn check_va(&self, va: usize) -> Result<(), MmuError> {
        if va >= self.max_va() {
            Err(MmuError::AddressOutOfRange)
        } else {
            Ok(())
        }
    }

    fn next_or_alloc(&mut self, table: *mut TranslationTable, idx: usize) -> Result<*mut TranslationTable, MmuError> {
        // SAFETY: Per `PageTableBuilder::new`, `table` is valid, 4 KiB-aligned, uniquely owned,
        // and any allocated or linked child table is identity-mapped and writable.
        unsafe {
            let desc = (*table).entries[idx];
            if desc.is_valid() {
                if !desc.is_table() {
                    return Err(MmuError::ConflictWithBlock);
                }
                return Ok(desc.addr() as *mut TranslationTable);
            }
            let next = self.alloc.alloc_table().ok_or(MmuError::OutOfTableMemory)?;
            (*next).zero();
            (*table).entries[idx] = PageDesc::table(next as usize);
            Ok(next)
        }
    }

    fn walk_to_l1(&mut self, va: usize) -> Result<*mut TranslationTable, MmuError> {
        match self.va_bits {
            VaBits::Bits39 => Ok(self.root),
            VaBits::Bits48 => {
                let l0_idx = (va >> 39) & 0x1ff;
                self.next_or_alloc(self.root, l0_idx)
            }
        }
    }

    /// Maps a 1 GiB block at L1.
    pub fn map_block_1g(&mut self, va: usize, pa: usize, flags: PageFlags) -> Result<(), MmuError> {
        self.check_va(va)?;
        if (va & (BLOCK_1G - 1)) != 0 || (pa & (BLOCK_1G - 1)) != 0 {
            return Err(MmuError::UnalignedAddress);
        }
        let l1 = self.walk_to_l1(va)?;
        let l1_idx = (va >> 30) & 0x1ff;
        // SAFETY: `l1` is a valid, uniquely owned L1 table; `l1_idx < ENTRIES_PER_TABLE`.
        unsafe { (*l1).entries[l1_idx] = PageDesc::block(pa, flags) };
        Ok(())
    }

    /// Maps a 2 MiB block at L2.
    pub fn map_block_2m(&mut self, va: usize, pa: usize, flags: PageFlags) -> Result<(), MmuError> {
        self.check_va(va)?;
        if (va & (BLOCK_2M - 1)) != 0 || (pa & (BLOCK_2M - 1)) != 0 {
            return Err(MmuError::UnalignedAddress);
        }
        let l1 = self.walk_to_l1(va)?;
        let l1_idx = (va >> 30) & 0x1ff;
        let l2 = self.next_or_alloc(l1, l1_idx)?;
        let l2_idx = (va >> 21) & 0x1ff;
        // SAFETY: `l2` is a valid, uniquely owned L2 table; `l2_idx < ENTRIES_PER_TABLE`.
        unsafe { (*l2).entries[l2_idx] = PageDesc::block(pa, flags) };
        Ok(())
    }

    /// Maps a single 4 KiB page at L3.
    pub fn map_page(&mut self, va: usize, pa: usize, flags: PageFlags) -> Result<(), MmuError> {
        self.check_va(va)?;
        if (va & (PAGE_SIZE - 1)) != 0 || (pa & (PAGE_SIZE - 1)) != 0 {
            return Err(MmuError::UnalignedAddress);
        }
        let l1 = self.walk_to_l1(va)?;
        let l1_idx = (va >> 30) & 0x1ff;
        let l2 = self.next_or_alloc(l1, l1_idx)?;
        let l2_idx = (va >> 21) & 0x1ff;
        let l3 = self.next_or_alloc(l2, l2_idx)?;
        let l3_idx = (va >> 12) & 0x1ff;
        // SAFETY: `l3` is a valid, uniquely owned L3 table; `l3_idx < ENTRIES_PER_TABLE`.
        unsafe { (*l3).entries[l3_idx] = PageDesc::page(pa, flags) };
        Ok(())
    }

    /// Maps `[va, va + size)` to `[pa, pa + size)` using 1 GiB / 2 MiB blocks
    /// where alignment permits and 4 KiB pages for edges/small ranges.
    pub fn map_range(
        &mut self,
        mut va: usize,
        mut pa: usize,
        size: usize,
        flags: PageFlags,
    ) -> Result<(), MmuError> {
        if size == 0 {
            return Ok(());
        }
        if (va & (PAGE_SIZE - 1)) != 0 || (pa & (PAGE_SIZE - 1)) != 0 || (size & (PAGE_SIZE - 1)) != 0
        {
            return Err(MmuError::UnalignedAddress);
        }
        let mut remaining = size;
        while remaining > 0 {
            if remaining >= BLOCK_1G && (va & (BLOCK_1G - 1)) == 0 && (pa & (BLOCK_1G - 1)) == 0 {
                self.map_block_1g(va, pa, flags)?;
                va += BLOCK_1G;
                pa += BLOCK_1G;
                remaining -= BLOCK_1G;
            } else if remaining >= BLOCK_2M
                && (va & (BLOCK_2M - 1)) == 0
                && (pa & (BLOCK_2M - 1)) == 0
            {
                self.map_block_2m(va, pa, flags)?;
                va += BLOCK_2M;
                pa += BLOCK_2M;
                remaining -= BLOCK_2M;
            } else {
                self.map_page(va, pa, flags)?;
                va += PAGE_SIZE;
                pa += PAGE_SIZE;
                remaining -= PAGE_SIZE;
            }
        }
        Ok(())
    }

    /// Maps a single 4 KiB user-accessible page at L3 (`AP[1]=1, PXN=1`).
    ///
    /// Note: if an enclosing 1 GiB or 2 MiB block already exists at L1/L2,
    /// this splits the block into L2/L3 tables automatically so unified
    /// `TTBR0_EL1` identity maps can cleanly carve out EL0 user pages!
    pub fn map_user_page(
        &mut self,
        va: usize,
        pa: usize,
        mut flags: PageFlags,
    ) -> Result<(), MmuError> {
        self.check_va(va)?;
        if (va & (PAGE_SIZE - 1)) != 0 || (pa & (PAGE_SIZE - 1)) != 0 {
            return Err(MmuError::UnalignedAddress);
        }
        flags.user = true;
        let l1 = self.walk_to_l1(va)?;
        let l1_idx = (va >> 30) & 0x1ff;
        let l2 = self.split_or_alloc_l2(l1, l1_idx)?;
        let l2_idx = (va >> 21) & 0x1ff;
        let l3 = self.split_or_alloc_l3(l2, l2_idx)?;
        let l3_idx = (va >> 12) & 0x1ff;
        // SAFETY: `l3` is a valid, uniquely owned L3 table; `l3_idx < ENTRIES_PER_TABLE`.
        // Caller is responsible for TLB maintenance if modifying an active table.
        unsafe { (*l3).entries[l3_idx] = PageDesc::page(pa, flags) };
        Ok(())
    }

    /// Unmaps a single 4 KiB L3 user page at `va`, returning the previously
    /// mapped physical address if present.
    ///
    /// Does not split block mappings; returns [`MmuError::ConflictWithBlock`] if
    /// `va` falls inside an L1/L2 block descriptor. Caller must issue TLB
    /// maintenance (e.g. `tlbi_vaae1is(va)`) when modifying an active table.
    pub fn unmap_user_page(&mut self, va: usize) -> Result<Option<usize>, MmuError> {
        self.check_va(va)?;
        if (va & (PAGE_SIZE - 1)) != 0 {
            return Err(MmuError::UnalignedAddress);
        }
        // SAFETY: Per `PageTableBuilder::new`, `self.root` and linked child tables
        // are valid, 4 KiB-aligned, uniquely owned, and identity-mapped.
        unsafe {
            let l1 = match self.va_bits {
                VaBits::Bits39 => self.root,
                VaBits::Bits48 => {
                    let d0 = (*self.root).entries[(va >> 39) & 0x1ff];
                    if !d0.is_valid() {
                        return Ok(None);
                    }
                    if !d0.is_table() {
                        return Err(MmuError::ConflictWithBlock);
                    }
                    d0.addr() as *mut TranslationTable
                }
            };
            let d1 = (*l1).entries[(va >> 30) & 0x1ff];
            if !d1.is_valid() {
                return Ok(None);
            }
            if !d1.is_table() {
                return Err(MmuError::ConflictWithBlock);
            }
            let l2 = d1.addr() as *mut TranslationTable;
            let d2 = (*l2).entries[(va >> 21) & 0x1ff];
            if !d2.is_valid() {
                return Ok(None);
            }
            if !d2.is_table() {
                return Err(MmuError::ConflictWithBlock);
            }
            let l3 = d2.addr() as *mut TranslationTable;
            let l3_idx = (va >> 12) & 0x1ff;
            let old = (*l3).entries[l3_idx];
            if !old.is_valid() {
                return Ok(None);
            }
            let old_pa = old.addr();
            (*l3).entries[l3_idx] = PageDesc::invalid();
            Ok(Some(old_pa))
        }
    }

    /// Updates permissions on an existing 4 KiB L3 user page mapping at `va`
    /// while preserving its physical address. PROT_NONE uses an EL1-only,
    /// read-only, non-executable descriptor until access is restored.
    ///
    /// Returns `Ok(true)` if the descriptor was updated, `Ok(false)` if `va` is
    /// not currently mapped, or [`MmuError::ConflictWithBlock`] if mapped by an
    /// L1/L2 block. Caller must issue TLB maintenance when modifying an active
    /// table.
    pub fn protect_user_page(
        &mut self,
        va: usize,
        mut flags: PageFlags,
    ) -> Result<bool, MmuError> {
        self.check_va(va)?;
        if (va & (PAGE_SIZE - 1)) != 0 {
            return Err(MmuError::UnalignedAddress);
        }
        if !flags.user {
            flags.writable = false;
            flags.executable = false;
        }
        // SAFETY: Per `PageTableBuilder::new`, `self.root` and linked child tables
        // are valid, 4 KiB-aligned, uniquely owned, and identity-mapped.
        unsafe {
            let l1 = match self.va_bits {
                VaBits::Bits39 => self.root,
                VaBits::Bits48 => {
                    let d0 = (*self.root).entries[(va >> 39) & 0x1ff];
                    if !d0.is_valid() {
                        return Ok(false);
                    }
                    if !d0.is_table() {
                        return Err(MmuError::ConflictWithBlock);
                    }
                    d0.addr() as *mut TranslationTable
                }
            };
            let d1 = (*l1).entries[(va >> 30) & 0x1ff];
            if !d1.is_valid() {
                return Ok(false);
            }
            if !d1.is_table() {
                return Err(MmuError::ConflictWithBlock);
            }
            let l2 = d1.addr() as *mut TranslationTable;
            let d2 = (*l2).entries[(va >> 21) & 0x1ff];
            if !d2.is_valid() {
                return Ok(false);
            }
            if !d2.is_table() {
                return Err(MmuError::ConflictWithBlock);
            }
            let l3 = d2.addr() as *mut TranslationTable;
            let l3_idx = (va >> 12) & 0x1ff;
            let old = (*l3).entries[l3_idx];
            if !old.is_valid() {
                return Ok(false);
            }
            (*l3).entries[l3_idx] = PageDesc::page(old.addr(), flags);
            Ok(true)
        }
    }

    fn split_or_alloc_l2(
        &mut self,
        l1: *mut TranslationTable,
        l1_idx: usize,
    ) -> Result<*mut TranslationTable, MmuError> {
        // SAFETY: `l1` is a valid, uniquely owned table and `alloc_table` returns a valid
        // identity-mapped 4 KiB-aligned table.
        unsafe {
            let desc = (*l1).entries[l1_idx];
            if !desc.is_valid() || desc.is_table() {
                return self.next_or_alloc(l1, l1_idx);
            }
            // Split 1 GiB block into 512 × 2 MiB blocks preserving attributes.
            let base_pa = desc.addr();
            let attrs = desc.0 & !DESC_ADDR_MASK & !(DESC_VALID | DESC_TABLE_OR_PAGE);
            let l2 = self.alloc.alloc_table().ok_or(MmuError::OutOfTableMemory)?;
            for i in 0..ENTRIES_PER_TABLE {
                let pa = base_pa + i * BLOCK_2M;
                (*l2).entries[i] = PageDesc(((pa as u64) & DESC_ADDR_MASK) | attrs | DESC_VALID);
            }
            (*l1).entries[l1_idx] = PageDesc::table(l2 as usize);
            Ok(l2)
        }
    }

    fn split_or_alloc_l3(
        &mut self,
        l2: *mut TranslationTable,
        l2_idx: usize,
    ) -> Result<*mut TranslationTable, MmuError> {
        // SAFETY: `l2` is a valid, uniquely owned table and `alloc_table` returns a valid
        // identity-mapped 4 KiB-aligned table.
        unsafe {
            let desc = (*l2).entries[l2_idx];
            if !desc.is_valid() || desc.is_table() {
                return self.next_or_alloc(l2, l2_idx);
            }
            // Split 2 MiB block into 512 × 4 KiB pages preserving attributes.
            let base_pa = desc.addr();
            let attrs = desc.0 & !DESC_ADDR_MASK & !(DESC_VALID | DESC_TABLE_OR_PAGE);
            let l3 = self.alloc.alloc_table().ok_or(MmuError::OutOfTableMemory)?;
            for i in 0..ENTRIES_PER_TABLE {
                let pa = base_pa + i * PAGE_SIZE;
                (*l3).entries[i] =
                    PageDesc(((pa as u64) & DESC_ADDR_MASK) | attrs | DESC_TABLE_OR_PAGE | DESC_VALID);
            }
            (*l2).entries[l2_idx] = PageDesc::table(l3 as usize);
            Ok(l3)
        }
    }

    /// Identity-maps `[base, base + size)` with explicit `flags`.
    pub fn identity_map_range(
        &mut self,
        base: usize,
        size: usize,
        flags: PageFlags,
    ) -> Result<(), MmuError> {
        self.map_range(base, base, size, flags)
    }

    /// Identity-maps normal write-back RAM (`RWX` for early kernel bring-up).
    pub fn identity_map_ram(&mut self, base: usize, size: usize) -> Result<(), MmuError> {
        self.map_range(base, base, size, PageFlags::kernel_rwx())
    }

    /// Identity-maps Device-nGnRnE MMIO register space (`RW`, non-exec).
    pub fn identity_map_mmio(&mut self, base: usize, size: usize) -> Result<(), MmuError> {
        self.map_range(base, base, size, PageFlags::mmio())
    }

    /// Software walk returning the translated physical address if mapped.
    pub fn translate(&self, va: usize) -> Option<usize> {
        if va >= self.max_va() {
            return None;
        }
        // SAFETY: Per `PageTableBuilder::new`, `self.root` and all linked child tables
        // are valid, aligned, identity-mapped `TranslationTable` instances.
        unsafe {
            let l1 = match self.va_bits {
                VaBits::Bits39 => self.root,
                VaBits::Bits48 => {
                    let d0 = (*self.root).entries[(va >> 39) & 0x1ff];
                    if !d0.is_table() {
                        return None;
                    }
                    d0.addr() as *mut TranslationTable
                }
            };
            let d1 = (*l1).entries[(va >> 30) & 0x1ff];
            if !d1.is_valid() {
                return None;
            }
            if !d1.is_table() {
                return Some(d1.addr() | (va & (BLOCK_1G - 1)));
            }
            let l2 = d1.addr() as *mut TranslationTable;
            let d2 = (*l2).entries[(va >> 21) & 0x1ff];
            if !d2.is_valid() {
                return None;
            }
            if !d2.is_table() {
                return Some(d2.addr() | (va & (BLOCK_2M - 1)));
            }
            let l3 = d2.addr() as *mut TranslationTable;
            let d3 = (*l3).entries[(va >> 12) & 0x1ff];
            if !d3.is_table() {
                return None;
            }
            Some(d3.addr() | (va & (PAGE_SIZE - 1)))
        }
    }
}

/// Programs `MAIR_EL1`, `TCR_EL1`, `TTBR0_EL1`, `TTBR1_EL1`, invalidates TLB,
/// and enables MMU + caches in `SCTLR_EL1`.
///
/// # Safety
/// The caller must ensure the currently executing PC, stack, and active MMIO
/// regions are validly mapped (typically identity-mapped in `ttbr0_pa`).
pub unsafe fn enable_mmu(ttbr0_pa: usize, ttbr1_pa: usize, tcr: u64, mair: u64) {
    barrier::dsb_sy();
    // SAFETY: The caller provides the EL1 translation regime and valid page tables.
    unsafe {
        sysreg::write_mair_el1(mair);
        sysreg::write_tcr_el1(tcr);
        sysreg::write_ttbr0_el1(ttbr0_pa as u64);
        sysreg::write_ttbr1_el1(ttbr1_pa as u64);
    }
    barrier::isb();
    tlbflush::tlbi_vmalle1();

    let mut sctlr = sysreg::read_sctlr_el1();
    sctlr |= sysreg::sctlr::M | sysreg::sctlr::C | sysreg::sctlr::I;
    // SAFETY: The caller provides the EL1 translation regime and valid page tables.
    unsafe { sysreg::write_sctlr_el1(sctlr) };
    barrier::dsb_sy();
    barrier::isb();
}

/// Enables the EL1 MMU using a single unified `TTBR0_EL1` table (setting
/// `TTBR1_EL1 = 0` and checking `CurrentEL == 1`).
///
/// # Safety
/// The caller must ensure `ttbr0_pa` identity-maps all executing kernel text,
/// data, stack, and active MMIO peripherals before calling.
pub unsafe fn enable_mmu_el1(ttbr0_pa: usize, tcr: u64, mair: u64) -> bool {
    if sysreg::current_el() != 1 {
        return false;
    }
    barrier::dsb_sy();
    cacheflush::icache_inv_all();
    // SAFETY: The caller provides the EL1 translation regime and valid page tables.
    unsafe {
        sysreg::write_mair_el1(mair);
        sysreg::write_tcr_el1(tcr);
        sysreg::write_ttbr0_el1(ttbr0_pa as u64);
        sysreg::write_ttbr1_el1(0);
    }
    barrier::isb();
    tlbflush::tlbi_vmalle1();

    let mut sctlr = sysreg::read_sctlr_el1();
    // Ensure WXN is clear when using early RWX mappings, enable M/C/I.
    sctlr &= !sysreg::sctlr::WXN;
    sctlr |= sysreg::sctlr::M | sysreg::sctlr::C | sysreg::sctlr::I;
    // SAFETY: The caller provides the EL1 translation regime and valid page tables.
    unsafe { sysreg::write_sctlr_el1(sctlr) };
    barrier::dsb_sy();
    barrier::isb();
    true
}

/// Returns `true` if the EL1 MMU (`SCTLR_EL1.M`) is currently enabled.
#[inline]
pub fn is_mmu_enabled() -> bool {
    (sysreg::read_sctlr_el1() & sysreg::sctlr::M) != 0
}

/// Returns the architectural paging status register (`SCTLR_EL1`).
#[inline]
pub fn paging_status() -> u64 {
    sysreg::read_sctlr_el1()
}

/// Enables EL1 stage-1 paging using `root_pa` with default 39-bit VA and `MAIR_DEFAULT`.
///
/// # Safety
/// `root_pa` must reference a valid identity-mapped 4 KiB-aligned page table tree.
pub unsafe fn enable_kernel_mmu(root_pa: usize) -> bool {
    let pa_bits = sysreg::pa_range_bits(sysreg::read_id_aa64mmfr0_el1());
    let tcr = build_tcr_el1(VaBits::Bits39, pa_bits);
    // SAFETY: Caller guarantees `root_pa` holds valid identity mappings.
    unsafe { enable_mmu_el1(root_pa, tcr, MAIR_DEFAULT) }
}

/// Translates an active user-mode virtual address to a physical address via `AT S1E0R`.
///
/// Returns `None` if user mode is inactive or the translation faults (`PAR_EL1.F == 1`).
#[inline]
pub fn translate_user_pa(va: usize) -> Option<u64> {
    if !crate::usermode::is_user_mode_active() {
        return None;
    }
    let prev = disable_all_exceptions();
    let par: u64;
    // SAFETY: `AT S1E0R` performs a hardware address-translation lookup without
    // faulting on unmapped `va` (recording fault status in `PAR_EL1.F`). `DAIF`
    // is masked until `PAR_EL1` is read so no exception can clobber it.
    unsafe {
        asm!("at s1e0r, {}", in(reg) va as u64, options(nostack, preserves_flags));
        barrier::isb();
        asm!("mrs {}, par_el1", out(reg) par, options(nomem, nostack, preserves_flags));
    }
    restore_daif(prev);
    if (par & 1) == 0 {
        Some((par & 0x0000_FFFF_FFFF_F000) | ((va as u64) & 0x0FFF))
    } else {
        None
    }
}

/// Checks whether user-space virtual page `va` is mapped for read (`write = false`)
/// or write (`write = true`) access under the active EL0 translation tables.
#[inline]
pub fn user_page_ok(va: usize, write: bool) -> bool {
    if write {
        at_s1e0w_ok(va)
    } else {
        at_s1e0r_ok(va)
    }
}

/// Rebases internal table-pointer descriptors in a copied user page-table arena
/// from `[old_base, old_end)` to `new_base`, leaving external/shared leaf frames untouched.
///
/// # Safety
/// `new_base` must point to a writable, 4 KiB-aligned array of `table_count`
/// valid [`TranslationTable`] structures owned exclusively by the caller.
pub unsafe fn rebase_user_tables(
    new_base: usize,
    table_count: usize,
    old_base: usize,
    old_end: usize,
) {
    // SAFETY: Caller guarantees exclusive ownership of `table_count` aligned tables at `new_base`.
    let tables = unsafe {
        core::slice::from_raw_parts_mut(new_base as *mut TranslationTable, table_count)
    };
    for table in tables {
        for d in &mut table.entries {
            let old = d.addr();
            if d.is_table() && (old_base..old_end).contains(&old) {
                d.0 = d.0 - old as u64 + (new_base + (old - old_base)) as u64;
            }
        }
    }
}

/// Activates a user page-table root at `root_pa` (switches `TTBR0_EL1` if paging is
/// already enabled, otherwise enables EL1 stage-1 paging with 39-bit VA).
///
/// # Safety
/// `root_pa` must reference a valid identity-mapped 4 KiB-aligned translation table tree.
pub unsafe fn activate_user_root(root_pa: usize) -> bool {
    // SAFETY: Caller guarantees valid kernel RAM/MMIO identity mappings at `root_pa`.
    let ok = unsafe {
        if is_mmu_enabled() {
            crate::usermode::set_user_ttbr0(root_pa as u64, 0);
            true
        } else {
            enable_mmu_el1(root_pa, build_tcr_el1(VaBits::Bits39, 40), MAIR_DEFAULT)
        }
    };
    if ok {
        cacheflush::icache_inv_all();
    }
    ok
}

/// Checks via Stage-1 EL0 read translation (`AT S1E0R`) whether `va` is mapped
/// readable from EL0 under the active `TTBR0_EL1` / `TCR_EL1` regime.
///
/// Masks `DAIF` around the instruction and `PAR_EL1` read so an asynchronous
/// exception cannot clobber `PAR_EL1` mid-check. Assumes execution at EL1 or higher.
#[inline]
pub fn at_s1e0r_ok(va: usize) -> bool {
    let prev = disable_all_exceptions();
    let par: u64;
    // SAFETY: `AT S1E0R` performs a hardware address-translation lookup without
    // faulting on unmapped `va` (recording fault status in `PAR_EL1.F`). Assumes
    // caller executes at EL1 or higher; `DAIF` is masked until `PAR_EL1` is read.
    unsafe {
        asm!("at s1e0r, {}", in(reg) va as u64, options(nostack, preserves_flags));
        barrier::isb();
        asm!("mrs {}, par_el1", out(reg) par, options(nomem, nostack, preserves_flags));
    }
    restore_daif(prev);
    (par & 1) == 0
}

/// Checks via Stage-1 EL0 write translation (`AT S1E0W`) whether `va` is mapped
/// writable from EL0 under the active `TTBR0_EL1` / `TCR_EL1` regime.
///
/// Masks `DAIF` around the instruction and `PAR_EL1` read so an asynchronous
/// exception cannot clobber `PAR_EL1` mid-check. Assumes execution at EL1 or higher.
#[inline]
pub fn at_s1e0w_ok(va: usize) -> bool {
    let prev = disable_all_exceptions();
    let par: u64;
    // SAFETY: `AT S1E0W` performs a hardware address-translation lookup without
    // faulting on unmapped `va` (recording fault status in `PAR_EL1.F`). Assumes
    // caller executes at EL1 or higher; `DAIF` is masked until `PAR_EL1` is read.
    unsafe {
        asm!("at s1e0w, {}", in(reg) va as u64, options(nostack, preserves_flags));
        barrier::isb();
        asm!("mrs {}, par_el1", out(reg) par, options(nomem, nostack, preserves_flags));
    }
    restore_daif(prev);
    (par & 1) == 0
}
