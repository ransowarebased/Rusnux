//! Early ARM64 memory discovery and the live EL0 page-table callback.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use rusnux_arch_aarch64::mmu::{
    PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits,
};
use rusnux_arch_aarch64::{barrier, tlbflush};
use rusnux_of::fdt::{Fdt, MemRange, ReservedMemRange};

/// Maximum RAM regions discovered from FDT (must match `rusnux_mm::pmm::MAX_RAM_REGIONS`).
pub const MAX_RAM_REGIONS: usize = 16;
/// Maximum reserved memory regions discovered from FDT (must match `rusnux_mm::pmm::MAX_RESERVED_REGIONS`).
pub const MAX_RESERVED_REGIONS: usize = 64;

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

static ROOT_PT_BINDING: AtomicPtr<AtomicUsize> = AtomicPtr::new(core::ptr::null_mut());

/// Binds the shared kernel root page-table physical address slot.
pub fn register_root_pt(slot: &'static AtomicUsize) {
    ROOT_PT_BINDING.store(core::ptr::from_ref(slot).cast_mut(), Ordering::Release);
}

/// Loads the active root page-table physical address, or `0` if unbound.
#[inline]
pub fn load_root_pt_pa() -> usize {
    let ptr = ROOT_PT_BINDING.load(Ordering::Acquire);
    if ptr.is_null() {
        0
    } else {
        // SAFETY: `register_root_pt` accepts only `'static` references.
        unsafe { (*ptr).load(Ordering::Acquire) }
    }
}

/// Stores the active root page-table physical address into the bound slot.
#[inline]
pub fn store_root_pt_pa(root_pa: usize) {
    let ptr = ROOT_PT_BINDING.load(Ordering::Acquire);
    if !ptr.is_null() {
        // SAFETY: `register_root_pt` accepts only `'static` references.
        unsafe { (*ptr).store(root_pa, Ordering::Release) };
    }
}

extern "C" {
    static __image_start: u8;
    static __image_end: u8;
    #[cfg(not(test))]
    static __text_start: u8;
    #[cfg(not(test))]
    static __text_end: u8;
}

/// One snapshot feeds both the frame allocator and the initial translation tables.
pub struct BootMemory {
    /// Physical region occupied by the kernel image.
    pub image: PhysRegion,
    /// Physical region occupied by the kernel executable code (`.text`).
    pub text: PhysRegion,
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
        #[cfg(not(test))]
        let text = {
            let text_start = core::ptr::addr_of!(__text_start) as u64;
            let text_end = core::ptr::addr_of!(__text_end) as u64;
            PhysRegion::new(text_start, text_end.checked_sub(text_start)?)
        };
        #[cfg(test)]
        let text = image;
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
            dtb,
            ram,
            reserved,
        })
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
    let root_pa = load_root_pt_pa();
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
