#![no_std]
//! Memory management subsystem: physical frame allocator (`pmm`),
//! coalescing kernel heap (`heap`), and virtual address space tracker (`vmm`).

extern crate alloc;

pub mod fadvise;
#[path = "slob.rs"]
pub mod heap;
pub mod madvise;
#[cfg(target_arch = "aarch64")]
pub mod memfd;
pub mod mlock;
#[cfg(target_arch = "aarch64")]
pub mod mmap;
#[cfg(target_arch = "aarch64")]
pub mod mprotect;
pub mod mremap;
pub mod msync;
#[path = "page_alloc.rs"]
pub mod pmm;
pub mod readahead;
#[cfg(target_arch = "aarch64")]
pub mod shmem;
#[path = "vma.rs"]
pub mod vmm;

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
