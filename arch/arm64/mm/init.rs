//! Early ARM64 memory discovery and the live EL0 page-table callback.

use alloc::vec::Vec;
use rusnux_arch::{barrier, tlbflush};
use rusnux_arch_aarch64::mmu::{
    MmuError, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits,
};
pub use rusnux_arch_aarch64::sections;
use rusnux_kernel_core::current_root_pt;
use rusnux_kernel_core::mm::pmm::{MAX_RAM_REGIONS, MAX_RESERVED_REGIONS};
use rusnux_of::fdt::{Fdt, MemRange, ReservedMemRange};

/// Half-open physical address interval `[base, base + size)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhysRegion {
    /// Starting physical byte address.
    pub base: u64,
    /// Length of the region in bytes.
    pub size: u64,
}

impl PhysRegion {
    /// Creates a physical region covering `[base, base + size)`.
    pub const fn new(base: u64, size: u64) -> Self {
        Self { base, size }
    }

    /// Returns the exclusive end address (saturating on `u64` overflow).
    pub const fn end(&self) -> u64 {
        self.base.saturating_add(self.size)
    }

    /// Returns `true` if `self` and `other` share at least one byte.
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.base < other.end() && other.base < self.end()
    }
}

/// One snapshot feeds both the frame allocator and the initial translation tables.
pub struct BootMemory {
    /// Physical region occupied by the kernel image.
    pub image: PhysRegion,
    /// Physical region occupied by the kernel executable code (`.text`).
    pub text: PhysRegion,
    /// Physical region occupied by the kernel constants (`.rodata` and relocated constants).
    pub rodata: PhysRegion,
    /// Usable physical RAM regions.
    pub ram: Vec<PhysRegion>,
    /// Reserved physical memory regions.
    pub reserved: Vec<PhysRegion>,
    /// Physical region occupied by the live DTB.
    pub dtb: PhysRegion,
    /// Optional physical region occupied by the firmware initramfs image.
    pub initrd: PhysRegion,
}

impl BootMemory {
    /// Discovers physical RAM, reserved memory, and optional strict MMIO bounds from `fdt`.
    pub fn discover(
        fdt: &Fdt<'_>,
        dtb_ptr: usize,
        strict_mmio: bool,
        mmio: impl FnOnce(&mut dyn FnMut(u64, u64)),
        buffers: impl FnOnce(&mut dyn FnMut(u64, u64)),
    ) -> Option<Self> {
        let region = |(base, len): (usize, usize)| PhysRegion::new(base as u64, len as u64);
        let image = region(sections::image());
        let text = region(sections::text());
        let rodata = region(sections::rodata());
        let dtb = PhysRegion::new(dtb_ptr as u64, fdt.totalsize() as u64);
        let mut regions = [MemRange::default(); MAX_RAM_REGIONS + 1];
        let count = fdt.memory_regions(&mut regions);
        let mut ranges = [ReservedMemRange::default(); MAX_RESERVED_REGIONS];
        let n = fdt.reserved_memory_regions(&mut ranges);
        // Leave slots for the Image, DTB and optional external initramfs.
        if count > MAX_RAM_REGIONS || n > MAX_RESERVED_REGIONS - 3 {
            return None;
        }
        let ram: Vec<_> = regions[..count]
            .iter()
            .filter(|r| r.size > 0)
            .map(|r| PhysRegion::new(r.base, r.size))
            .collect();
        let reserved: Vec<_> = ranges[..n]
            .iter()
            .filter(|r| r.size > 0)
            .map(|r| PhysRegion::new(r.base, r.size))
            .collect();
        if ram.is_empty()
            || ram
                .iter()
                .chain(&reserved)
                .any(|r| r.base.checked_add(r.size).is_none())
        {
            return None;
        }
        if strict_mmio {
            // Do not alias RAM as device memory, even with 2 MiB page rounding.
            let block = rusnux_arch_aarch64::mmu::BLOCK_2M as u64;
            let mut valid = true;
            mmio(&mut |base, size| {
                if !valid {
                    return;
                }
                let begin = base & !(block - 1);
                let Some(end) = base.checked_add(size).map(|e| e.next_multiple_of(block)) else {
                    valid = false;
                    return;
                };
                let window = PhysRegion::new(begin, end - begin);
                if ram
                    .iter()
                    .chain(&reserved)
                    .chain([&image, &dtb])
                    .any(|r| window.overlaps(r))
                {
                    valid = false;
                }
            });
            buffers(&mut |base, size| {
                if !valid {
                    return;
                }
                let region = PhysRegion::new(base, size);
                let start = base & !(block - 1);
                let Some(end) = base.checked_add(size).map(|e| e.next_multiple_of(block)) else {
                    valid = false;
                    return;
                };
                let mapped = PhysRegion::new(start, end - start);
                if !reserved.contains(&region) || mapped.overlaps(&image) || mapped.overlaps(&dtb) {
                    valid = false;
                }
            });
            if !valid {
                return None;
            }
        }
        Some(Self {
            image,
            text,
            rodata,
            dtb,
            initrd: PhysRegion::default(),
            ram,
            reserved,
        })
    }
}

/// Failure returned by [`map_user_page_cb`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapUserPageError {
    /// Active root page table physical address has not been installed yet.
    RootTableUnset,
    /// Page-table mapping failed with the underlying MMU error.
    Mmu(MmuError),
}

/// Maps one user page into the active root page table and invalidates TLBs.
pub fn map_user_page_cb<A: PageTableAllocator + Default>(
    va: usize,
    pa: usize,
    flags: PageFlags,
) -> Result<(), MapUserPageError> {
    let root_pa = current_root_pt();
    if root_pa == 0 {
        return Err(MapUserPageError::RootTableUnset);
    }
    let mut alloc = A::default();
    // SAFETY: `root_pa` points to the live, 4 KiB-aligned L1 table installed at boot,
    // serialized by `RUNTIME` lock during `on_svc`.
    let mut pt = unsafe {
        PageTableBuilder::new(root_pa as *mut TranslationTable, VaBits::Bits39, &mut alloc)
    };
    pt.map_user_page(va, pa, flags)
        .map_err(MapUserPageError::Mmu)?;
    barrier::dsb_ish();
    tlbflush::tlbi_vmalle1is();
    Ok(())
}
