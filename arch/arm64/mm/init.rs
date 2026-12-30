//! Early ARM64 memory discovery and the live EL0 page-table callback.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rusnux_arch_aarch64::mmu::{
    PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits,
};
use rusnux_arch_aarch64::{barrier, tlbflush};
use rusnux_kernel_core::fdt::{Fdt, MemRange, ReservedMemRange};
use rusnux_kernel_core::mm::pmm::{PhysRegion, MAX_RAM_REGIONS, MAX_RESERVED_REGIONS, PMM};
pub use rusnux_kernel_core::ROOT_PT_PA;

extern "C" {
    static __image_start: u8;
    static __image_end: u8;
}

/// One snapshot feeds both the frame allocator and the initial translation tables.
pub struct BootMemory {
    /// Physical region occupied by the kernel image.
    pub image: PhysRegion,
    /// Usable physical RAM regions.
    pub ram: Vec<PhysRegion>,
    /// Reserved physical memory regions.
    pub reserved: Vec<PhysRegion>,
    /// Physical region occupied by the live DTB.
    pub dtb: PhysRegion,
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
        let start = core::ptr::addr_of!(__image_start) as u64;
        let end = core::ptr::addr_of!(__image_end) as u64;
        let image = PhysRegion::new(start, end.checked_sub(start)?);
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
            dtb,
            ram,
            reserved,
        })
    }

    /// Initializes the global PMM from this memory snapshot.
    pub fn init_pmm(&self) -> (u64, u64) {
        let mut pmm = PMM.lock();
        for r in &self.ram {
            pmm.add_ram_region(r.base, r.size);
        }
        pmm.reserve_region(self.image.base, self.image.size);
        if self.dtb.size != 0 {
            pmm.reserve_region(self.dtb.base, self.dtb.size);
        }
        for r in &self.reserved {
            pmm.reserve_region(r.base, r.size);
        }
        let stats = pmm.stats();
        (stats.total_ram_bytes, stats.reserved_bytes)
    }
}

/// Maps one user page into the active root page table and invalidates TLBs.
// Preserves the `MapPageFn` callback ABI (`fn(usize, usize, PageFlags) -> Result<(), ()>`).
#[allow(clippy::result_unit_err)]
pub fn map_user_page_cb<A: PageTableAllocator + Default>(
    va: usize,
    pa: usize,
    flags: PageFlags,
) -> Result<(), ()> {
    let root_pa = ROOT_PT_PA.load(Ordering::Acquire);
    if root_pa == 0 {
        return Err(());
    }
    let mut alloc = A::default();
    // SAFETY: `root_pa` points to the live, 4 KiB-aligned L1 table installed at boot,
    // serialized by `RUNTIME` lock during `on_svc`.
    let mut pt = unsafe {
        PageTableBuilder::new(root_pa as *mut TranslationTable, VaBits::Bits39, &mut alloc)
    };
    pt.map_user_page(va, pa, flags).map_err(|_| ())?;
    barrier::dsb_ish();
    tlbflush::tlbi_vmalle1is();
    Ok(())
}
