//! x86-64 four-level page tables (Linux `arch/x86/mm/pgtable.c`).
//!
//! Table pages are reached through the kernel identity map (physical address
//! equals virtual address). Builders never flush the TLB; callers editing a
//! live tree do it through `tlbflush`. Non-executable leaves set NX, which
//! needs `EFER.NXE`: `mmu_context::switch_mm` turns it on before loading `CR3`.

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
use crate::mmu_context::current_root;
use crate::mmu_context::switch_mm;

/// Base translation page size (4 KiB).
pub const PAGE_SIZE: usize = 4096;
/// Bit shift corresponding to [`PAGE_SIZE`].
pub const PAGE_SHIFT: usize = 12;
/// Exclusive upper bound of the canonical user (lower-half) address space.
pub const USER_VA_LIMIT: usize = 1usize << 47;
/// Default base of the user virtual-address window (64 GiB).
///
/// Placed above low 4 GiB RAM/MMIO/AHCI/GOP regions and well inside the
/// canonical lower half (`Bits39`/`Bits48`).
pub const USER_WINDOW_BASE: usize = 0x0000_0010_0000_0000;
/// Default exclusive upper bound of the user virtual-address window (64 GiB + 128 MiB).
pub const USER_WINDOW_END: usize = 0x0000_0010_0800_0000;
/// 2 MiB large page size.
pub const BLOCK_2M: usize = 2 * 1024 * 1024;
/// 1 GiB large page size.
pub const BLOCK_1G: usize = 1024 * 1024 * 1024;
/// Entries per 4 KiB table.
pub const ENTRIES_PER_TABLE: usize = 512;
/// Unused on x86-64 (memory types come from the reset-default PAT); kept for API parity.
pub const MAIR_DEFAULT: u64 = (0x44 << 8) | (0xFF << 16);

pub(crate) const PRESENT: u64 = 1 << 0;
pub(crate) const WRITE: u64 = 1 << 1;
pub(crate) const USER: u64 = 1 << 2;
const PWT: u64 = 1 << 3;
const PCD: u64 = 1 << 4;
/// Page-size bit of a PDPT or PD entry.
pub(crate) const LARGE: u64 = 1 << 7;
/// Software bit: 4 KiB leaf installed for a user mapping (moved by fork).
const SOFT_USER: u64 = 1 << 9;
/// Software bit: entry pointing to a child table (moved by fork).
pub(crate) const SOFT_TABLE: u64 = 1 << 10;
const NX: u64 = 1 << 63;
/// Physical address field of an entry.
pub(crate) const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Portable memory caching attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemAttr {
    /// Uncached device MMIO (`PCD|PWT`, UC).
    Device,
    /// Non-cacheable memory (`PCD`, UC-, so an MTRR may make it write-combining).
    NormalNc,
    /// Write-back cacheable memory.
    NormalWb,
}

/// Portable page mapping permissions and caching attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFlags {
    /// Writable mapping.
    pub writable: bool,
    /// Executable mapping.
    pub executable: bool,
    /// User-mode accessible mapping.
    pub user: bool,
    /// Global mapping hint. Not encoded, so that a `CR3` reload is a full flush.
    pub global: bool,
    /// Memory attribute.
    pub attr: MemAttr,
}

impl PageFlags {
    const fn kernel(writable: bool, executable: bool, attr: MemAttr) -> Self {
        Self {
            writable,
            executable,
            user: false,
            global: true,
            attr,
        }
    }
    const fn user(writable: bool, executable: bool) -> Self {
        Self {
            writable,
            executable,
            user: true,
            global: false,
            attr: MemAttr::NormalWb,
        }
    }
    /// Kernel RWX normal memory (legacy helper; prefer [`Self::kernel_rw`] / [`Self::kernel_rx`] for W^X).
    pub const fn kernel_rwx() -> Self {
        Self::kernel(true, true, MemAttr::NormalWb)
    }
    /// Kernel RW normal memory.
    pub const fn kernel_rw() -> Self {
        Self::kernel(true, false, MemAttr::NormalWb)
    }
    /// Kernel RX normal memory.
    pub const fn kernel_rx() -> Self {
        Self::kernel(false, true, MemAttr::NormalWb)
    }
    /// Kernel RO normal memory.
    pub const fn kernel_ro() -> Self {
        Self::kernel(false, false, MemAttr::NormalWb)
    }
    /// Device MMIO mapping.
    pub const fn mmio() -> Self {
        Self::kernel(true, false, MemAttr::Device)
    }
    /// Normal non-cacheable mapping.
    pub const fn normal_nc() -> Self {
        Self::kernel(true, false, MemAttr::NormalNc)
    }
    /// User RX mapping.
    pub const fn user_rx() -> Self {
        Self::user(false, true)
    }
    /// User RO mapping.
    pub const fn user_ro() -> Self {
        Self::user(false, false)
    }
    /// User RW mapping.
    pub const fn user_rw() -> Self {
        Self::user(true, false)
    }
    /// User RWX mapping.
    pub const fn user_rwx() -> Self {
        Self::user(true, true)
    }

    const fn entry_bits(self) -> u64 {
        let mut bits = PRESENT;
        if self.writable {
            bits |= WRITE;
        }
        if self.user {
            bits |= USER;
        }
        if !self.executable {
            bits |= NX;
        }
        match self.attr {
            MemAttr::Device => bits | PCD | PWT,
            MemAttr::NormalNc => bits | PCD,
            MemAttr::NormalWb => bits,
        }
    }
}

/// Errors returned by page-table operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmuError {
    /// Address is not aligned to the required boundary.
    Unaligned,
    /// Page-table frame allocator is exhausted.
    OutOfMemory,
    /// Entry already occupied by a conflicting mapping.
    AlreadyMapped,
    /// Virtual or physical address is outside the supported range.
    InvalidAddress,
    /// A large page covers an address that needs a 4 KiB operation.
    Unsupported,
}

/// One 4 KiB table at any of the four levels.
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct TranslationTable {
    /// Raw entries.
    pub entries: [u64; ENTRIES_PER_TABLE],
}

impl TranslationTable {
    /// Returns an empty zeroed table.
    pub const fn empty() -> Self {
        Self {
            entries: [0; ENTRIES_PER_TABLE],
        }
    }
}

/// Virtual address width selector of the shared API. x86-64 always uses four levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaBits {
    /// Ignored.
    Bits39,
    /// Ignored.
    Bits48,
}

/// There is no `TCR_EL1` on x86-64; returns `0`.
pub const fn build_tcr_el1(_va_bits: VaBits, _pa_bits: u8) -> u64 {
    0
}

/// Allocator trait supplying zeroed 4 KiB table pages.
pub trait PageTableAllocator {
    /// Allocates a zeroed 4 KiB table and returns its identity-mapped pointer.
    fn alloc_table(&mut self) -> Option<*mut TranslationTable>;
}

/// Allocates the root (PML4) of a user address space (Linux `pgd_alloc`).
pub fn pgd_alloc<A: PageTableAllocator>(alloc: &mut A) -> Option<*mut TranslationTable> {
    alloc.alloc_table()
}

/// Whether the kernel identity window `[base, base + len)` may be kept in an
/// address space whose user mappings live below `user_end`.
///
/// Kernel memory is identity mapped in the lower half, so the boot code must
/// hand over RAM (holding the kernel image, stacks and descriptor tables) and
/// device windows that lie entirely above the user window.
pub const fn kernel_window_ok(base: usize, len: usize, user_end: usize) -> bool {
    len == 0 || (base >= user_end && base <= USER_VA_LIMIT && len <= USER_VA_LIMIT - base)
}

/// Whether the kernel identity window `[base, base + len)` is disjoint from
/// the user window `[user_base, user_end)`.
///
/// Returns `true` when `len == 0` or the ranges do not overlap and the kernel
/// window fits within `[0, USER_VA_LIMIT]`.
pub const fn kernel_window_disjoint(
    base: usize,
    len: usize,
    user_base: usize,
    user_end: usize,
) -> bool {
    if len == 0 {
        return true;
    }
    if base > USER_VA_LIMIT || len > USER_VA_LIMIT - base {
        return false;
    }
    if user_base >= user_end {
        return true;
    }
    let end = base + len;
    end <= user_base || base >= user_end
}

const fn level_shift(level: u32) -> u32 {
    12 + 9 * level
}

/// Index of `va` in a table of `level` (0 = PT, 3 = PML4).
pub(crate) const fn table_index(va: usize, level: u32) -> usize {
    (va >> level_shift(level)) & (ENTRIES_PER_TABLE - 1)
}

/// Returns the leaf entry mapping `va`, its level and the AND of all entries on
/// the path (effective present, write and user bits).
///
/// # Safety
/// `root` must head a table tree whose tables are all readable at their physical address.
unsafe fn walk(root: *const TranslationTable, va: usize) -> Option<(u64, u32, u64)> {
    if va >= USER_VA_LIMIT {
        return None;
    }
    let (mut table, mut perms, mut nx_any) = (root, u64::MAX, 0u64);
    let mut level = 3;
    loop {
        // SAFETY: Caller guarantees every linked table is readable; the index is below 512.
        let entry = unsafe { (*table).entries[table_index(va, level)] };
        if entry & PRESENT == 0 {
            return None;
        }
        perms &= entry;
        nx_any |= entry & NX;
        if level == 0 || (level < 3 && entry & LARGE != 0) {
            return Some((entry, level, (perms & !NX) | nx_any));
        }
        table = (entry & ADDR_MASK) as usize as *const TranslationTable;
        level -= 1;
    }
}

fn leaf_pa(entry: u64, level: u32, va: usize) -> usize {
    let offset = (1usize << level_shift(level)) - 1;
    ((entry & ADDR_MASK) as usize & !offset) | (va & offset)
}

/// Physical address of `va` if user mode may read (or, with `write`, write) it.
///
/// # Safety
/// Same contract as [`walk`].
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
))]
unsafe fn user_pa(root: *const TranslationTable, va: usize, write: bool) -> Option<usize> {
    let need = if write { USER | WRITE } else { USER };
    // SAFETY: Forwarded caller contract.
    let (entry, level, perms) = unsafe { walk(root, va) }?;
    (perms & need == need).then(|| leaf_pa(entry, level, va))
}

/// Incremental builder for one table tree.
pub struct PageTableBuilder<'a, A: PageTableAllocator> {
    root: *mut TranslationTable,
    pub(crate) alloc: &'a mut A,
}

impl<'a, A: PageTableAllocator> PageTableBuilder<'a, A> {
    /// Edits the tree headed by `root`.
    ///
    /// # Safety
    /// `root` must be a 4 KiB-aligned table (zeroed or built by this module),
    /// uniquely owned for `'a`; it, its children and the tables returned by
    /// `alloc` must be reachable at their physical addresses.
    pub unsafe fn new(root: *mut TranslationTable, _va_bits: VaBits, alloc: &'a mut A) -> Self {
        Self { root, alloc }
    }

    fn check(va: usize, pa: usize) -> Result<(), MmuError> {
        if va >= USER_VA_LIMIT || pa as u64 > ADDR_MASK | 0xfff {
            Err(MmuError::InvalidAddress)
        } else if (va | pa) & (PAGE_SIZE - 1) != 0 {
            Err(MmuError::Unaligned)
        } else {
            Ok(())
        }
    }

    // Installs a kernel leaf at `level`. Repeating an identical mapping is accepted.
    fn map_leaf(
        &mut self,
        va: usize,
        pa: usize,
        flags: PageFlags,
        level: u32,
    ) -> Result<(), MmuError> {
        let large = if level > 0 { LARGE } else { 0 };
        let new = pa as u64 | flags.entry_bits() | large;
        // Accessed and dirty are set by the CPU.
        let ignore = (1 << 5) | (1 << 6);
        let mut table = self.root;
        for l in (level + 1..4).rev() {
            let idx = table_index(va, l);
            // SAFETY: `table` belongs to the tree owned per `new`; `idx < 512`.
            let entry = unsafe { (*table).entries[idx] };
            if entry & (PRESENT | LARGE) == PRESENT | LARGE {
                // SAFETY: Same tree; `walk` only reads it.
                let same = unsafe { walk(self.root, va) }.is_some_and(|(e, found, _)| {
                    leaf_pa(e, found, va) == pa && (e ^ new) & !(ADDR_MASK | LARGE | ignore) == 0
                });
                return if same {
                    Ok(())
                } else {
                    Err(MmuError::AlreadyMapped)
                };
            }
            table = self.next_table(table, idx, l)?;
        }
        // SAFETY: `table` belongs to the owned tree; the index is below 512.
        let slot = unsafe { &mut (*table).entries[table_index(va, level)] };
        if *slot & PRESENT != 0 && (*slot ^ new) & !ignore != 0 {
            return Err(MmuError::AlreadyMapped);
        }
        *slot = new;
        Ok(())
    }

    fn identity_map(&mut self, base: usize, size: usize, flags: PageFlags) -> Result<(), MmuError> {
        let end = base.checked_add(size).ok_or(MmuError::InvalidAddress)?;
        if (base | size) & (PAGE_SIZE - 1) != 0 {
            return Err(MmuError::Unaligned);
        }
        let mut va = base;
        while va < end {
            Self::check(va, va)?;
            // A refused large page (the slot already holds 4 KiB entries) is mapped by pages.
            if va & (BLOCK_2M - 1) == 0
                && end - va >= BLOCK_2M
                && self.map_leaf(va, va, flags, 1).is_ok()
            {
                va += BLOCK_2M;
            } else {
                self.map_leaf(va, va, flags, 0)?;
                va += PAGE_SIZE;
            }
        }
        Ok(())
    }

    /// Identity-maps a device window uncached, with 2 MiB pages where aligned.
    pub fn identity_map_mmio(&mut self, base: usize, size: usize) -> Result<(), MmuError> {
        self.identity_map(base, size, PageFlags::mmio())
    }

    /// Identity-maps a kernel RAM window as writable and non-executable (W^X),
    /// with 2 MiB pages where aligned.
    ///
    /// Callers that execute kernel code from identity-mapped RAM must map the
    /// code range separately via [`Self::identity_map_text`] so data, heap, and
    /// stacks remain non-executable (`NX` requires `EFER.NXE`, enabled by
    /// `mmu_context::switch_mm`).
    pub fn identity_map_ram(&mut self, base: usize, size: usize) -> Result<(), MmuError> {
        self.identity_map(base, size, PageFlags::kernel_rw())
    }

    /// Identity-maps a kernel code (`.text`) window as read-only and executable
    /// (W^X), with 2 MiB pages where aligned.
    ///
    /// Must not overlap writable windows mapped with [`Self::identity_map_ram`]
    /// or [`Self::identity_map_mmio`].
    pub fn identity_map_text(&mut self, base: usize, size: usize) -> Result<(), MmuError> {
        self.identity_map(base, size, PageFlags::kernel_rx())
    }

    /// Identity-maps kernel constants (`.rodata`) as read-only and
    /// non-executable, with 2 MiB pages where aligned.
    ///
    /// Must not overlap writable windows, as with [`Self::identity_map_text`].
    pub fn identity_map_rodata(&mut self, base: usize, size: usize) -> Result<(), MmuError> {
        self.identity_map(base, size, PageFlags::kernel_ro())
    }

    /// Maps one 4 KiB page, refusing to replace a different mapping.
    pub fn map_page(&mut self, va: usize, pa: usize, flags: PageFlags) -> Result<(), MmuError> {
        Self::check(va, pa)?;
        self.map_leaf(va, pa, flags, 0)
    }

    /// Maps or replaces one 4 KiB user page, splitting a covering large page.
    pub fn map_user_page(
        &mut self,
        va: usize,
        pa: usize,
        mut flags: PageFlags,
    ) -> Result<(), MmuError> {
        Self::check(va, pa)?;
        flags.user = true;
        let mut table = self.root;
        for level in (1..4).rev() {
            table = self.next_table(table, table_index(va, level), level)?;
        }
        // SAFETY: `table` is a PT of the owned tree; the index is below 512.
        unsafe {
            (*table).entries[table_index(va, 0)] = pa as u64 | flags.entry_bits() | SOFT_USER;
        }
        Ok(())
    }

    // Returns the present PT slot for `va`, without allocating or splitting.
    fn user_slot(&mut self, va: usize) -> Result<Option<&mut u64>, MmuError> {
        Self::check(va, 0)?;
        let mut table = self.root;
        for level in (1..4).rev() {
            // SAFETY: `table` belongs to the tree owned per `new`; the index is below 512.
            let entry = unsafe { (*table).entries[table_index(va, level)] };
            if entry & PRESENT == 0 {
                return Ok(None);
            }
            if entry & LARGE != 0 {
                return Err(MmuError::Unsupported);
            }
            table = (entry & ADDR_MASK) as usize as *mut TranslationTable;
        }
        // SAFETY: `table` is a PT of the owned tree, borrowed through `&mut self`.
        let slot = unsafe { &mut (*table).entries[table_index(va, 0)] };
        Ok((*slot & PRESENT != 0).then_some(slot))
    }

    /// Unmaps one 4 KiB page and returns the physical address it held.
    pub fn unmap_user_page(&mut self, va: usize) -> Result<Option<usize>, MmuError> {
        Ok(self.user_slot(va)?.map(|slot| {
            let pa = (*slot & ADDR_MASK) as usize;
            *slot = 0;
            pa
        }))
    }

    /// Changes the permissions of a mapped 4 KiB page, keeping its frame.
    /// Without `flags.user` (`PROT_NONE`) the page becomes inaccessible to user mode.
    pub fn protect_user_page(&mut self, va: usize, mut flags: PageFlags) -> Result<bool, MmuError> {
        if !flags.user {
            flags.writable = false;
            flags.executable = false;
        }
        Ok(match self.user_slot(va)? {
            Some(slot) => {
                *slot = (*slot & ADDR_MASK) | flags.entry_bits() | SOFT_USER;
                true
            }
            None => false,
        })
    }

    /// Walks the tree and returns the physical address mapped at `va`.
    pub fn translate(&self, va: usize) -> Option<usize> {
        // SAFETY: The tree is owned and identity-reachable per `new`.
        unsafe { walk(self.root, va) }.map(|(entry, level, _)| leaf_pa(entry, level, va))
    }
}

/// Loads `root_pa` into `CR3`. Long mode already has paging on, so `tcr` and `mair` are unused.
///
/// # Safety
/// Same contract as `mmu_context::switch_mm`.
pub unsafe fn enable_mmu_el1(root_pa: usize, _tcr: u64, _mair: u64) -> bool {
    // SAFETY: Forwarded caller contract.
    unsafe { switch_mm(root_pa) }
}

/// Loads the kernel table tree at `root_pa`.
///
/// # Safety
/// Same contract as `mmu_context::switch_mm`.
pub unsafe fn enable_kernel_mmu(root_pa: usize) -> bool {
    // SAFETY: Forwarded caller contract.
    unsafe { switch_mm(root_pa) }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
const CR0_WP: u64 = 1 << 16;

/// Returns `CR0` (`0` on hosted builds).
pub fn paging_status() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let cr0: u64;
        // SAFETY: Reading `CR0` at ring 0 has no side effects.
        unsafe {
            core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        }
        cr0
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    0
}

/// Sets `CR0.WP`, without which ring 0 can write to read-only pages (no-op on
/// hosted builds).
pub fn enable_write_protect() {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: Ring-0 code. The kernel writes through writable mappings only.
    unsafe {
        core::arch::asm!("mov cr0, {}", in(reg) paging_status() | CR0_WP, options(nostack));
    }
}

/// Returns `true` if `CR0.PG` is set.
pub fn is_mmu_enabled() -> bool {
    paging_status() & (1 << 31) != 0
}

fn current_user_pa(va: usize, write: bool) -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let root = current_root() as *const TranslationTable;
        // SAFETY: The live `CR3` tree sits in identity-mapped RAM.
        unsafe { user_pa(root, va, write) }
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    {
        let _ = (va, write);
        None
    }
}

/// Whether user mode may read `va` under the current `CR3`.
pub fn at_s1e0r_ok(va: usize) -> bool {
    user_page_ok(va, false)
}

/// Whether user mode may write `va` under the current `CR3`.
pub fn at_s1e0w_ok(va: usize) -> bool {
    user_page_ok(va, true)
}

/// Whether user mode may read, or with `write` also write, `va` under the current `CR3`.
pub fn user_page_ok(va: usize, write: bool) -> bool {
    current_user_pa(va, write).is_some()
}

/// Translates a user-readable address under the current `CR3`.
pub fn translate_user_pa(va: usize) -> Option<u64> {
    current_user_pa(va, false).map(|pa| pa as u64)
}

/// Inspects effective leaf permissions for `va` in `root`:
/// returns `Some((present, writable, executable))`, or `None` if unmapped.
///
/// # Safety
/// `root` must head a table tree whose tables are all readable at their physical address.
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
))]
unsafe fn pte_flags_in(root: *const TranslationTable, va: usize) -> Option<(bool, bool, bool)> {
    // SAFETY: Forwarded caller contract.
    let (_entry, _level, perms) = unsafe { walk(root, va) }?;
    Some((perms & PRESENT != 0, perms & WRITE != 0, perms & NX == 0))
}

/// Walks the live `CR3` page tables and returns `(present, writable, executable)`
/// for `va`, or `None` if unmapped (or on hosted builds).
///
/// Intended for hardware W^X self-verification at boot.
pub fn current_pte_flags(va: usize) -> Option<(bool, bool, bool)> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        let root = current_root() as *const TranslationTable;
        // SAFETY: The live `CR3` tree sits in identity-mapped RAM.
        unsafe { pte_flags_in(root, va) }
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    {
        let _ = va;
        None
    }
}

/// Moves table pointers and user leaves of a copied arena from
/// `[old_base, old_end)` to `new_base`. Kernel identity entries and frames
/// outside the range (shared memory) are left alone.
///
/// # Safety
/// `new_base` must point to `table_count` writable tables owned exclusively by
/// the caller.
pub unsafe fn rebase_user_tables(
    new_base: usize,
    table_count: usize,
    old_base: usize,
    old_end: usize,
) {
    // SAFETY: Caller guarantees exclusive ownership of `table_count` aligned tables.
    let tables =
        unsafe { core::slice::from_raw_parts_mut(new_base as *mut TranslationTable, table_count) };
    for entry in tables.iter_mut().flat_map(|t| t.entries.iter_mut()) {
        let old = (*entry & ADDR_MASK) as usize;
        if *entry & (SOFT_TABLE | SOFT_USER) != 0 && (old_base..old_end).contains(&old) {
            *entry = (*entry & !ADDR_MASK) | (new_base + (old - old_base)) as u64;
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::{vec, vec::Vec};

    // Contiguous arena; host virtual addresses stand in for physical ones.
    struct Arena {
        tables: Vec<TranslationTable>,
        used: usize,
    }
    impl Arena {
        fn new() -> Self {
            Self {
                tables: vec![TranslationTable::empty(); 16],
                used: 0,
            }
        }
        fn base(&mut self) -> usize {
            self.tables.as_mut_ptr() as usize
        }
    }
    impl PageTableAllocator for Arena {
        fn alloc_table(&mut self) -> Option<*mut TranslationTable> {
            if self.used >= self.tables.len() {
                return None;
            }
            // `as_mut_ptr` borrows no element, so tables already handed out stay valid.
            // SAFETY: `self.used` is below the length of the vector.
            let table = unsafe { self.tables.as_mut_ptr().add(self.used) };
            self.used += 1;
            Some(table)
        }
    }

    fn builder(arena: &mut Arena) -> (*mut TranslationTable, PageTableBuilder<'_, Arena>) {
        let root = pgd_alloc(arena).unwrap();
        // SAFETY: A fresh zeroed root owned by the arena.
        (root, unsafe {
            PageTableBuilder::new(root, VaBits::Bits48, arena)
        })
    }

    fn access(root: *mut TranslationTable, va: usize) -> (bool, bool) {
        // SAFETY: The test tree lives in the arena.
        unsafe {
            (
                user_pa(root, va, false).is_some(),
                user_pa(root, va, true).is_some(),
            )
        }
    }

    #[test]
    fn map_translate_protect_unmap() {
        let mut arena = Arena::new();
        let (root, mut pt) = builder(&mut arena);
        pt.map_user_page(0x40_0000, 0x1234_5000, PageFlags::user_rw())
            .unwrap();
        assert_eq!(pt.translate(0x40_0123), Some(0x1234_5123));
        assert_eq!(pt.translate(0x40_1000), None);
        assert_eq!(access(root, 0x40_0000), (true, true));

        assert_eq!(
            pt.protect_user_page(0x40_0000, PageFlags::user_ro()),
            Ok(true)
        );
        assert_eq!(access(root, 0x40_0000), (true, false));
        let none = PageFlags {
            user: false,
            ..PageFlags::user_rw()
        };
        assert_eq!(pt.protect_user_page(0x40_0000, none), Ok(true));
        assert_eq!(access(root, 0x40_0000), (false, false));
        assert_eq!(pt.translate(0x40_0000), Some(0x1234_5000));

        assert_eq!(pt.unmap_user_page(0x40_0000), Ok(Some(0x1234_5000)));
        assert_eq!(pt.unmap_user_page(0x40_0000), Ok(None));
        assert_eq!(
            pt.protect_user_page(0x7000_0000, PageFlags::user_ro()),
            Ok(false)
        );
        assert_eq!(pt.translate(0x40_0000), None);
    }

    #[test]
    fn entry_encoding() {
        assert_eq!(PageFlags::kernel_rwx().entry_bits(), PRESENT | WRITE);
        assert_eq!(PageFlags::kernel_rw().entry_bits(), PRESENT | WRITE | NX);
        assert_eq!(PageFlags::kernel_rx().entry_bits(), PRESENT);
        assert_eq!(PageFlags::kernel_ro().entry_bits(), PRESENT | NX);
        assert_eq!(
            PageFlags::user_rw().entry_bits(),
            PRESENT | WRITE | USER | NX
        );
        assert_eq!(PageFlags::user_rx().entry_bits(), PRESENT | USER);
        assert_eq!(
            PageFlags::mmio().entry_bits(),
            PRESENT | WRITE | PCD | PWT | NX
        );
        assert_eq!(
            PageFlags::normal_nc().entry_bits(),
            PRESENT | WRITE | PCD | NX
        );
    }

    #[test]
    fn identity_map_enforces_wx_and_mmio_attributes() {
        let mut arena = Arena::new();
        let (root, mut pt) = builder(&mut arena);
        let perm_mask = PRESENT | WRITE | USER | PWT | PCD | NX;

        // Data RAM: writable, non-executable, supervisor, WB cacheable (2 MiB + 4 KiB).
        let ram_base = 0x1000_0000;
        let ram_len = BLOCK_2M + PAGE_SIZE;
        pt.identity_map_ram(ram_base, ram_len).unwrap();
        for (va, expect_level) in [(ram_base, 1), (ram_base + BLOCK_2M, 0)] {
            // SAFETY: The test tree lives in the arena.
            let (entry, level, _) = unsafe { walk(root, va) }.unwrap();
            assert_eq!(level, expect_level);
            assert_eq!(entry & perm_mask, PRESENT | WRITE | NX);
        }

        // Kernel text: read-only, executable, supervisor, WB cacheable (2 MiB + 4 KiB).
        let text_base = 0x1040_0000;
        let text_len = BLOCK_2M + PAGE_SIZE;
        pt.identity_map_text(text_base, text_len).unwrap();
        for (va, expect_level) in [(text_base, 1), (text_base + BLOCK_2M, 0)] {
            // SAFETY: The test tree lives in the arena.
            let (entry, level, _) = unsafe { walk(root, va) }.unwrap();
            assert_eq!(level, expect_level);
            assert_eq!(entry & perm_mask, PRESENT);
        }

        // MMIO: writable, non-executable, supervisor, uncached (2 MiB + 4 KiB).
        let mmio_base = 0x1080_0000;
        let mmio_len = BLOCK_2M + PAGE_SIZE;
        pt.identity_map_mmio(mmio_base, mmio_len).unwrap();
        for (va, expect_level) in [(mmio_base, 1), (mmio_base + BLOCK_2M, 0)] {
            // SAFETY: The test tree lives in the arena.
            let (entry, level, _) = unsafe { walk(root, va) }.unwrap();
            assert_eq!(level, expect_level);
            assert_eq!(entry & perm_mask, PRESENT | WRITE | PCD | PWT | NX);
        }

        // W^X: text and writable RAM must refuse to overlap.
        assert_eq!(
            pt.identity_map_text(ram_base, PAGE_SIZE),
            Err(MmuError::AlreadyMapped)
        );
        assert_eq!(
            pt.identity_map_ram(text_base, PAGE_SIZE),
            Err(MmuError::AlreadyMapped)
        );
    }

    #[test]
    fn identity_map_uses_large_pages_and_repeats() {
        let mut arena = Arena::new();
        let (root, mut pt) = builder(&mut arena);
        // One page before, one 2 MiB page, one page after.
        let (base, len) = (0x1000_0000 - PAGE_SIZE, BLOCK_2M + 2 * PAGE_SIZE);
        pt.identity_map_ram(base, len).unwrap();
        pt.identity_map_ram(base, len).unwrap();
        pt.identity_map_ram(0x1000_0000 + PAGE_SIZE, PAGE_SIZE)
            .unwrap();
        for va in [base, 0x1000_1234, 0x101f_ffff, 0x1020_0000] {
            assert_eq!(pt.translate(va), Some(va));
        }
        assert_eq!(pt.translate(base - 1), None);
        assert_eq!(pt.translate(0x1020_1000), None);
        // SAFETY: The test tree lives in the arena.
        assert_eq!(unsafe { walk(root, 0x1000_0000) }.unwrap().1, 1);
        assert_eq!(access(root, 0x1000_0000), (false, false));
        assert_eq!(pt.identity_map_ram(base, 1), Err(MmuError::Unaligned));
    }

    #[test]
    fn conflicts_report_already_mapped() {
        let mut arena = Arena::new();
        let (_, mut pt) = builder(&mut arena);
        pt.map_page(0x1000, 0x2000, PageFlags::kernel_rw()).unwrap();
        pt.map_page(0x1000, 0x2000, PageFlags::kernel_rw()).unwrap();
        assert_eq!(
            pt.map_page(0x1000, 0x3000, PageFlags::kernel_rw()),
            Err(MmuError::AlreadyMapped)
        );
        pt.identity_map_ram(BLOCK_1G, BLOCK_2M).unwrap();
        assert_eq!(
            pt.identity_map_mmio(BLOCK_1G, PAGE_SIZE),
            Err(MmuError::AlreadyMapped)
        );
        assert_eq!(
            pt.map_page(USER_VA_LIMIT, 0, PageFlags::kernel_rw()),
            Err(MmuError::InvalidAddress)
        );
    }

    #[test]
    fn user_page_splits_a_large_page() {
        let mut arena = Arena::new();
        let (root, mut pt) = builder(&mut arena);
        pt.identity_map_ram(BLOCK_2M, BLOCK_2M).unwrap();
        assert_eq!(pt.unmap_user_page(BLOCK_2M), Err(MmuError::Unsupported));
        pt.map_user_page(BLOCK_2M + PAGE_SIZE, 0x9000, PageFlags::user_rw())
            .unwrap();
        assert_eq!(pt.translate(BLOCK_2M + PAGE_SIZE), Some(0x9000));
        assert_eq!(
            pt.translate(BLOCK_2M + 2 * PAGE_SIZE),
            Some(BLOCK_2M + 2 * PAGE_SIZE)
        );
        assert_eq!(access(root, BLOCK_2M + PAGE_SIZE), (true, true));
        assert_eq!(access(root, BLOCK_2M), (false, false));
    }

    #[test]
    fn rebase_moves_tables_and_private_frames_only() {
        let mut parent = Arena::new();
        let old = parent.base();
        let old_end = old + 16 * PAGE_SIZE;
        let private = old + 15 * PAGE_SIZE;
        let (_, mut pt) = builder(&mut parent);
        // A kernel identity mapping of the arena itself must survive the fork.
        pt.identity_map_ram(private, PAGE_SIZE).unwrap();
        pt.map_user_page(0x40_0000, private, PageFlags::user_rw())
            .unwrap();
        pt.map_user_page(0x40_1000, 0x5000, PageFlags::user_rw())
            .unwrap();

        let mut child = Arena::new();
        child.tables.copy_from_slice(&parent.tables);
        let new = child.base();
        // SAFETY: `child` owns 16 tables copied from `parent`.
        unsafe { rebase_user_tables(new, 16, old, old_end) };
        parent.tables.fill(TranslationTable::empty());
        let root = child.tables.as_mut_ptr();
        // SAFETY: `child` holds the rebased tree.
        let pt = unsafe { PageTableBuilder::new(root, VaBits::Bits48, &mut child) };
        assert_eq!(pt.translate(0x40_0000), Some(new + 15 * PAGE_SIZE));
        assert_eq!(pt.translate(0x40_1000), Some(0x5000));
        assert_eq!(pt.translate(private), Some(private));
    }

    #[test]
    fn kernel_windows_must_clear_the_user_window() {
        assert!(kernel_window_ok(0x0800_0000, 0x1000, 0x0800_0000));
        assert!(kernel_window_ok(0, 0, 0x0800_0000));
        assert!(!kernel_window_ok(0x07ff_f000, 0x2000, 0x0800_0000));
        assert!(!kernel_window_ok(USER_VA_LIMIT, 0x1000, 0x0800_0000));
    }

    #[test]
    fn kernel_window_disjoint_checks_user_window_bounds() {
        const {
            assert!(USER_WINDOW_BASE == 0x0000_0010_0000_0000);
            assert!(USER_WINDOW_END == 0x0000_0010_0800_0000);
            assert!(USER_WINDOW_END < USER_VA_LIMIT);
        }
        // Low 512 MiB RAM is completely disjoint from [64 GiB, 64 GiB + 128 MiB).
        assert!(kernel_window_disjoint(
            0,
            512 * 1024 * 1024,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
        // Touching boundaries are disjoint.
        assert!(kernel_window_disjoint(
            USER_WINDOW_BASE - PAGE_SIZE,
            PAGE_SIZE,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
        assert!(kernel_window_disjoint(
            USER_WINDOW_END,
            PAGE_SIZE,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
        // Zero-length windows are always disjoint.
        assert!(kernel_window_disjoint(
            USER_WINDOW_BASE,
            0,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
        // Overlaps (left edge, right edge, inside, covering) are rejected.
        assert!(!kernel_window_disjoint(
            USER_WINDOW_BASE - PAGE_SIZE,
            2 * PAGE_SIZE,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
        assert!(!kernel_window_disjoint(
            USER_WINDOW_END - PAGE_SIZE,
            2 * PAGE_SIZE,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
        assert!(!kernel_window_disjoint(
            USER_WINDOW_BASE + PAGE_SIZE,
            PAGE_SIZE,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
        assert!(!kernel_window_disjoint(
            0,
            USER_WINDOW_END + PAGE_SIZE,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
        // Past USER_VA_LIMIT or overflowing is rejected.
        assert!(!kernel_window_disjoint(
            USER_VA_LIMIT,
            PAGE_SIZE,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
        assert!(!kernel_window_disjoint(
            usize::MAX - PAGE_SIZE,
            2 * PAGE_SIZE,
            USER_WINDOW_BASE,
            USER_WINDOW_END
        ));
    }

    #[test]
    fn pte_flags_reports_effective_wx_permissions() {
        let mut arena = Arena::new();
        let (root, mut pt) = builder(&mut arena);
        let rw_va = 0x2000_0000;
        let rx_va = 0x2020_0000;
        let ro_va = 0x2040_0000;
        let rwx_va = 0x2060_0000;

        pt.map_page(rw_va, rw_va, PageFlags::kernel_rw()).unwrap();
        pt.map_page(rx_va, rx_va, PageFlags::kernel_rx()).unwrap();
        pt.map_page(ro_va, ro_va, PageFlags::kernel_ro()).unwrap();
        pt.map_page(rwx_va, rwx_va, PageFlags::kernel_rwx())
            .unwrap();

        // SAFETY: The test tree lives in the arena.
        unsafe {
            assert_eq!(pte_flags_in(root, rw_va), Some((true, true, false)));
            assert_eq!(pte_flags_in(root, rx_va), Some((true, false, true)));
            assert_eq!(pte_flags_in(root, ro_va), Some((true, false, false)));
            assert_eq!(pte_flags_in(root, rwx_va), Some((true, true, true)));
            assert_eq!(pte_flags_in(root, 0x3000_0000), None);
        }

        // Propagate parent NX and read-only restrictions.
        // SAFETY: The test tree lives in the arena; restrict the PML4 entry for `rx_va`.
        unsafe {
            let pml4_idx = table_index(rx_va, 3);
            (*root).entries[pml4_idx] |= NX;
            (*root).entries[pml4_idx] &= !WRITE;
            assert_eq!(pte_flags_in(root, rx_va), Some((true, false, false)));
            assert_eq!(pte_flags_in(root, rw_va), Some((true, false, false)));
        }

        // Hosted builds have no live CR3.
        assert_eq!(current_pte_flags(rw_va), None);
    }
}
