//! Private user address spaces for the single-core process runner.
//! Keep pages in a bounded contiguous arena so fork can rebase its own tables.

use crate::mmap::{self, MmStruct, UserPagePool};
use crate::pmm::PMM;
use crate::vmm::AddressSpace;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use rusnux_arch::mmu::{
    self, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits, PAGE_SIZE,
};
use rusnux_arch::{barrier, cacheflush, mmu_context, pgalloc, tlbflush};
use rusnux_uapi::errno::Errno;

/// Physical address of the active user page-table root, shared with the boot mappings.
pub static ROOT_PT_PA: AtomicUsize = AtomicUsize::new(0);

/// Identity mappings retained across address space changes on the boot CPU.
pub struct UserLayout {
    /// Physical RAM base and length.
    pub ram: (usize, usize),
    /// Device windows discovered at boot, as (base, length) pairs.
    pub mmio: Vec<(usize, usize)>,
    /// Kernel code `(base, length)`, mapped as [`rusnux_arch::map_ram_wx`] says.
    pub text: Option<(usize, usize)>,
}

const SIZE: usize = 32 * 1024 * 1024;
const TABLES: usize = 128;
/// Exclusive end of the user window holding images, stacks and mappings.
pub const USER_END: usize = 0x0800_0000;
static USED: AtomicUsize = AtomicUsize::new(0);

/// Page tables taken from the prefix of an arena.
pub struct Alloc {
    base: usize,
    count: usize,
}
impl PageTableAllocator for Alloc {
    fn alloc_table(&mut self) -> Option<*mut TranslationTable> {
        if self.count >= TABLES {
            return None;
        }
        let ptr = (self.base + self.count * PAGE_SIZE) as *mut TranslationTable;
        self.count += 1;
        // SAFETY: The reserved prefix of this private arena contains only aligned tables.
        unsafe { ptr.write(TranslationTable::empty()) };
        Some(ptr)
    }
}

fn map(va: usize, pa: usize, flags: PageFlags) -> Result<(), ()> {
    let base = ROOT_PT_PA.load(Ordering::Acquire);
    if !(PAGE_SIZE..USER_END).contains(&va)
        || (va & (PAGE_SIZE - 1)) != 0
        || (pa & (PAGE_SIZE - 1)) != 0
    {
        return Err(());
    }
    // Never allow userspace to map this process's own page-table prefix.
    if (base..base + TABLES * PAGE_SIZE).contains(&pa) {
        return Err(());
    }
    let in_private_arena = (base + TABLES * PAGE_SIZE..base + SIZE).contains(&pa);
    if !in_private_arena && !PMM.lock().is_ram_frame(pa as u64) {
        return Err(());
    }
    let mut a = Alloc {
        base,
        count: USED.load(Ordering::Acquire),
    };
    // SAFETY: The syscall runtime lock serializes updates to the current arena.
    let mut pt =
        unsafe { PageTableBuilder::new(base as *mut TranslationTable, VaBits::Bits39, &mut a) };
    let res = pt.map_user_page(va, pa, flags);
    USED.store(a.count, Ordering::Release);
    barrier::dsb_ish();
    tlbflush::tlb_flush_all();
    res.map_err(|_| ())
}

fn unmap_at(base: usize, count: usize, va: usize) -> Result<Option<usize>, ()> {
    if !(PAGE_SIZE..USER_END).contains(&va) || (va & (PAGE_SIZE - 1)) != 0 {
        return Err(());
    }
    let mut a = Alloc { base, count };
    // SAFETY: Caller serializes updates to `base`; `unmap_user_page` never allocates.
    let mut pt =
        unsafe { PageTableBuilder::new(base as *mut TranslationTable, VaBits::Bits39, &mut a) };
    let res = pt.unmap_user_page(va);
    barrier::dsb_ish();
    tlbflush::tlb_flush_page(va);
    res.map_err(|_| ())
}

fn protect_at(base: usize, count: usize, va: usize, flags: PageFlags) -> Result<bool, ()> {
    if !(PAGE_SIZE..USER_END).contains(&va) || (va & (PAGE_SIZE - 1)) != 0 {
        return Err(());
    }
    let mut a = Alloc { base, count };
    // SAFETY: Caller serializes updates to `base`; `protect_user_page` never allocates.
    let mut pt =
        unsafe { PageTableBuilder::new(base as *mut TranslationTable, VaBits::Bits39, &mut a) };
    let res = pt.protect_user_page(va, flags);
    barrier::dsb_ish();
    tlbflush::tlb_flush_page(va);
    if flags.executable {
        cacheflush::icache_inv_all();
    }
    res.map_err(|_| ())
}

fn unmap(va: usize) -> Result<Option<usize>, ()> {
    unmap_at(
        ROOT_PT_PA.load(Ordering::Acquire),
        USED.load(Ordering::Acquire),
        va,
    )
}

fn protect(va: usize, flags: PageFlags) -> Result<bool, ()> {
    protect_at(
        ROOT_PT_PA.load(Ordering::Acquire),
        USED.load(Ordering::Acquire),
        va,
        flags,
    )
}

/// One private address space: its page tables followed by its frames.
pub struct Space {
    base: usize,
    tables: usize,
    heap: usize,
}

impl Space {
    /// Takes an arena from the frame allocator.
    pub fn allocate(layout: &UserLayout) -> Result<Self, Errno> {
        let base = PMM
            .lock()
            .alloc_contiguous(SIZE / PAGE_SIZE)
            .ok_or(Errno::ENOMEM)? as usize;
        let (start, len) = layout.ram;
        if base < start || base + SIZE > start + len {
            return Err(Errno::ENOMEM);
        }
        Ok(Self {
            base,
            tables: 0,
            heap: 0,
        })
    }

    /// Physical address of the arena, which is also its page-table root.
    pub fn base(&self) -> usize {
        self.base
    }

    /// Builds fresh page tables and lets `load` map an image into them, taking
    /// frames from the arena.
    pub fn load<T, E>(
        &mut self,
        layout: &UserLayout,
        load: impl FnOnce(
            &mut PageTableBuilder<'_, Alloc>,
            &mut dyn FnMut() -> Option<usize>,
        ) -> Result<T, E>,
    ) -> Result<T, Errno> {
        let mut windows = layout.mmio.iter().chain(core::iter::once(&layout.ram));
        if !windows.all(|&(base, len)| pgalloc::kernel_window_ok(base, len, USER_END)) {
            return Err(Errno::EINVAL);
        }
        let mut alloc = Alloc {
            base: self.base,
            count: 0,
        };
        let root = pgalloc::pgd_alloc(&mut alloc).ok_or(Errno::ENOMEM)?;
        // SAFETY: This is a fresh root in an inactive arena.
        let mut pt = unsafe { PageTableBuilder::new(root, VaBits::Bits39, &mut alloc) };
        for &(base, len) in &layout.mmio {
            pt.identity_map_mmio(base, len).map_err(|_| Errno::ENOMEM)?;
        }
        let (start, len) = layout.ram;
        rusnux_arch::map_ram_wx(&mut pt, start, len, layout.text)?;
        let mut next = self.base + TABLES * PAGE_SIZE;
        let end = self.base + SIZE;
        // Every segment and stack page gets a distinct frame outside the table prefix.
        let image = load(&mut pt, &mut || {
            (next < end).then(|| {
                let pa = next;
                next += PAGE_SIZE;
                pa
            })
        })
        .map_err(|_| {
            if next >= end {
                Errno::ENOMEM
            } else {
                Errno::ENOEXEC
            }
        })?;
        self.tables = alloc.count;
        self.heap = next;
        Ok(image)
    }

    /// Makes `mm` describe this address space: the areas of the loaded image,
    /// the unused frames as its pool and the callbacks editing the live tables.
    pub fn install(&self, mm: &mut MmStruct, mappings: &AddressSpace) {
        mm.vmm = mappings.clone();
        mm.vmm.va_limit = USER_END as u64;
        // SAFETY: Only the unused tail of the arena is handed to the process.
        mm.fallback_pool = unsafe { UserPagePool::new(self.heap, self.base + SIZE - self.heap) };
        mmap::set_map_page_cb(map);
        mmap::set_unmap_page_cb(unmap);
        mmap::set_protect_page_cb(protect);
    }

    /// Copies the arena into `child`, up to the pool mark `used_end`.
    pub fn copy_to(&mut self, child: &mut Self, used_end: usize) {
        self.tables = USED.load(Ordering::Acquire);
        child.tables = self.tables;
        child.heap = child.base + (self.heap - self.base);
        let tables_bytes = self.tables.saturating_mul(PAGE_SIZE).min(SIZE);
        let data_start = TABLES * PAGE_SIZE;
        let data_end = used_end
            .saturating_sub(self.base)
            .max(self.heap.saturating_sub(self.base))
            .clamp(data_start, SIZE);
        // SAFETY: Source and destination are separate PMM allocations. The child root
        // is inactive until every table and leaf has been rebased.
        // Shared PMM frames (e.g. `ashmem` `MAP_SHARED` pages) reside outside
        // `[self.base, self.base + SIZE)`, so they are intentionally NOT copied
        // or rebased — parent and child keep pointing at the exact same physical frame.
        unsafe {
            core::ptr::copy_nonoverlapping(
                self.base as *const u8,
                child.base as *mut u8,
                tables_bytes,
            );
            if data_end > data_start {
                core::ptr::copy_nonoverlapping(
                    (self.base + data_start) as *const u8,
                    (child.base + data_start) as *mut u8,
                    data_end - data_start,
                );
            }
            mmu::rebase_user_tables(child.base, self.tables, self.base, self.base + SIZE);
        }
    }

    /// Captures the current page-table count from `USED` when this `Space` is active,
    /// preventing context switches from resetting allocations made via `map()`.
    pub fn sync_tables(&mut self) {
        if ROOT_PT_PA.load(Ordering::Acquire) == self.base {
            self.tables = USED.load(Ordering::Acquire);
        }
    }

    /// Switches the CPU to this address space.
    pub fn activate(&self) -> Result<(), Errno> {
        // SAFETY: Every constructed root has identical kernel RAM and MMIO mappings.
        if !unsafe { mmu_context::switch_mm(self.base) } {
            return Err(Errno::EIO);
        }
        ROOT_PT_PA.store(self.base, Ordering::Release);
        USED.store(self.tables, Ordering::Release);
        Ok(())
    }
}
