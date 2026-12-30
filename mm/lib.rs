#![no_std]
//! Memory management subsystem: physical frame allocator (`pmm`),
//! coalescing kernel heap (`heap`), and virtual address space tracker (`vmm`).

extern crate alloc;

pub mod fadvise;
pub mod slob;
pub use slob as heap;
pub mod madvise;
pub mod memfd;
pub mod memory;
pub mod mlock;
pub mod mmap;
pub mod mprotect;
pub mod mremap;
pub mod msync;
pub mod page_alloc;
pub use page_alloc as pmm;
pub mod readahead;
pub mod shmem;
pub mod vma;
pub use vma as vmm;

/// Standard architectural page size (4 KiB).
pub const PAGE_SIZE: u64 = 4096;
/// Bit shift corresponding to [`PAGE_SIZE`] (`1 << 12 == 4096`).
pub const PAGE_SHIFT: u32 = 12;

/// Aligns `addr` downward to the nearest multiple of `align` (must be a power of two).
#[inline(always)]
pub const fn align_down(addr: u64, align: u64) -> u64 {
    addr & !(align - 1)
}

/// Aligns `addr` upward to the nearest multiple of `align` (must be a power of two).
#[inline(always)]
pub const fn align_up(addr: u64, align: u64) -> u64 {
    (addr + align - 1) & !(align - 1)
}
