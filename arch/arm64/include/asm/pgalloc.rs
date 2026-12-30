//! Page-table page allocation helpers (Linux `arch/arm64/include/asm/pgalloc.h`).

pub use crate::pgd::{kernel_window_ok, pgd_alloc};

use crate::mmu::{
    MmuError, PageDesc, PageTableAllocator, PageTableBuilder, TranslationTable, BLOCK_2M,
    DESC_ADDR_MASK, DESC_TABLE_OR_PAGE, DESC_VALID, ENTRIES_PER_TABLE, PAGE_SIZE,
};

impl<A: PageTableAllocator> PageTableBuilder<'_, A> {
    /// Returns the table linked at `table[idx]`, allocating it when invalid.
    pub(crate) fn next_or_alloc(
        &mut self,
        table: *mut TranslationTable,
        idx: usize,
    ) -> Result<*mut TranslationTable, MmuError> {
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

    /// Like `next_or_alloc`, first splitting a 1 GiB block at `l1[l1_idx]`.
    pub(crate) fn split_or_alloc_l2(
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

    /// Like `next_or_alloc`, first splitting a 2 MiB block at `l2[l2_idx]`.
    pub(crate) fn split_or_alloc_l3(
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
                (*l3).entries[i] = PageDesc(
                    ((pa as u64) & DESC_ADDR_MASK) | attrs | DESC_TABLE_OR_PAGE | DESC_VALID,
                );
            }
            (*l2).entries[l2_idx] = PageDesc::table(l3 as usize);
            Ok(l3)
        }
    }
}
