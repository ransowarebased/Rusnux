//! Root translation-table allocation (Linux `arch/arm64/mm/pgd.c`).

use crate::mmu::{PageTableAllocator, TranslationTable};

/// Allocates the root table of a user address space. Roots live in the address
/// space's private arena and are recycled with it.
pub fn pgd_alloc<A: PageTableAllocator>(alloc: &mut A) -> Option<*mut TranslationTable> {
    alloc.alloc_table()
}

/// Whether a kernel identity window may coexist with user mappings below `user_end`.
/// Always true: user pages split the covering kernel block.
pub const fn kernel_window_ok(_base: usize, _len: usize, _user_end: usize) -> bool {
    true
}
