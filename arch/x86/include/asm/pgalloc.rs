//! Page-table page allocation helpers (Linux `arch/x86/include/asm/pgalloc.h`).

pub use crate::mmu::{kernel_window_ok, pgd_alloc};

use crate::mmu::{
    MmuError, PageTableAllocator, PageTableBuilder, TranslationTable, ADDR_MASK, LARGE, PRESENT,
    SOFT_TABLE, USER, WRITE,
};

impl<A: PageTableAllocator> PageTableBuilder<'_, A> {
    /// Returns the child of `table[idx]` in a table of `level` (1 = PD, 3 = PML4),
    /// allocating it when empty. A large page is split into an equivalent child table.
    pub(crate) fn next_table(
        &mut self,
        table: *mut TranslationTable,
        idx: usize,
        level: u32,
    ) -> Result<*mut TranslationTable, MmuError> {
        // SAFETY: `table` belongs to the tree owned per `PageTableBuilder::new`; `idx < 512`.
        let entry = unsafe { (*table).entries[idx] };
        if entry & (PRESENT | LARGE) == PRESENT {
            return Ok((entry & ADDR_MASK) as usize as *mut TranslationTable);
        }
        let next = self.alloc.alloc_table().ok_or(MmuError::OutOfMemory)?;
        // SAFETY: `next` is a fresh zeroed table from the allocator.
        let child = unsafe { &mut (*next).entries };
        if entry & PRESENT != 0 {
            // A 1 GiB page becomes 2 MiB pages; a 2 MiB page becomes 4 KiB pages.
            let step = 1u64 << (12 + 9 * (level - 1));
            let flags = entry & !(ADDR_MASK | LARGE);
            let large = if level == 2 { LARGE } else { 0 };
            for (i, slot) in (0u64..).zip(child.iter_mut()) {
                *slot = ((entry & ADDR_MASK) + i * step) | flags | large;
            }
        }
        // Leaves decide the effective permissions.
        // SAFETY: Same slot as read above.
        unsafe { (*table).entries[idx] = next as u64 | PRESENT | WRITE | USER | SOFT_TABLE };
        Ok(next)
    }
}
