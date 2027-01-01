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
use rusnux_arch::{barrier, cacheflush, mmu_context, pgalloc, smp, tlbflush, IrqSafeSpinLock};
use rusnux_uapi::errno::Errno;

/// Physical address of the shared boot W^X kernel page-table root.
///
/// Secondary CPUs load this root during bring-up and whenever returning from
/// userspace or parking without an active user task.
pub static KERNEL_ROOT_PT_PA: AtomicUsize = AtomicUsize::new(0);

/// Legacy/boot active page-table root alias kept synchronized with CPU 0.
pub static ROOT_PT_PA: AtomicUsize = AtomicUsize::new(0);

static CPU_ROOT_PT: [AtomicUsize; smp::MAX_CPUS] = [const { AtomicUsize::new(0) }; smp::MAX_CPUS];
static CPU_USED_TABLES: [AtomicUsize; smp::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; smp::MAX_CPUS];

/// Returns the shared boot W^X kernel page-table root physical address.
#[inline]
pub fn kernel_root_pt() -> usize {
    let root = KERNEL_ROOT_PT_PA.load(Ordering::Acquire);
    if root != 0 {
        root
    } else {
        ROOT_PT_PA.load(Ordering::Acquire)
    }
}

/// Records the shared boot W^X kernel page-table root physical address.
#[inline]
pub fn set_kernel_root_pt(pa: usize) {
    KERNEL_ROOT_PT_PA.store(pa, Ordering::Release);
    ROOT_PT_PA.store(pa, Ordering::Release);
    let cpu = smp::cpu_id();
    if cpu < smp::MAX_CPUS {
        CPU_ROOT_PT[cpu].store(pa, Ordering::Release);
        CPU_USED_TABLES[cpu].store(0, Ordering::Release);
    }
}

/// Returns the active page-table root physical address for logical CPU `cpu`.
#[inline]
pub fn current_root_pt_for(cpu: usize) -> usize {
    if cpu < smp::MAX_CPUS {
        let pa = CPU_ROOT_PT[cpu].load(Ordering::Acquire);
        if pa != 0 {
            return pa;
        }
    }
    if cpu == 0 {
        let legacy = ROOT_PT_PA.load(Ordering::Acquire);
        if legacy != 0 {
            return legacy;
        }
    }
    KERNEL_ROOT_PT_PA.load(Ordering::Acquire)
}

/// Returns the active page-table root physical address on the calling CPU.
#[inline]
pub fn current_root_pt() -> usize {
    current_root_pt_for(smp::cpu_id())
}

/// Records the active page-table root physical address for logical CPU `cpu`.
#[inline]
pub fn set_current_root_pt_for(cpu: usize, pa: usize) {
    if cpu < smp::MAX_CPUS {
        CPU_ROOT_PT[cpu].store(pa, Ordering::Release);
    }
    if cpu == 0 {
        ROOT_PT_PA.store(pa, Ordering::Release);
    }
}

/// Records the active page-table root physical address on the calling CPU.
#[inline]
pub fn set_current_root_pt(pa: usize) {
    set_current_root_pt_for(smp::cpu_id(), pa);
}

/// Returns `true` if `base` is currently active on any CPU or is the kernel boot root.
pub fn is_root_active_on_any_cpu(base: usize) -> bool {
    if base == 0 {
        return false;
    }
    if KERNEL_ROOT_PT_PA.load(Ordering::Acquire) == base
        || ROOT_PT_PA.load(Ordering::Acquire) == base
    {
        return true;
    }
    CPU_ROOT_PT
        .iter()
        .any(|slot| slot.load(Ordering::Acquire) == base)
}

/// Switches the calling CPU back to [`KERNEL_ROOT_PT_PA`].
///
/// Returns `true` when the kernel root is installed (or was unset on host tests).
pub fn switch_to_kernel_root() -> bool {
    let root = kernel_root_pt();
    let cpu = smp::cpu_id();
    if root == 0 {
        set_current_root_pt_for(cpu, 0);
        set_used_tables_for(cpu, 0);
        return false;
    }
    // SAFETY: `KERNEL_ROOT_PT_PA` is the shared boot W^X kernel identity table.
    let ok = unsafe { mmu_context::switch_mm(root) };
    if ok {
        set_current_root_pt_for(cpu, root);
        set_used_tables_for(cpu, 0);
    }
    ok
}

#[inline]
fn current_used_tables_for(cpu: usize) -> usize {
    if cpu < smp::MAX_CPUS {
        CPU_USED_TABLES[cpu].load(Ordering::Acquire)
    } else {
        0
    }
}

#[inline]
fn set_used_tables_for(cpu: usize, count: usize) {
    if cpu < smp::MAX_CPUS {
        CPU_USED_TABLES[cpu].store(count, Ordering::Release);
    }
}

/// Identity mappings retained across address space changes on the boot CPU.
pub struct UserLayout {
    /// Physical RAM base and length.
    pub ram: (usize, usize),
    /// Additional non-contiguous RAM windows mapped `RW+NX`, as `(base, length)` pairs.
    pub extra_ram: Vec<(usize, usize)>,
    /// Device windows discovered at boot, as (base, length) pairs.
    pub mmio: Vec<(usize, usize)>,
    /// Normal non-cacheable windows (e.g. GOP framebuffer), as `(base, length)` pairs.
    pub normal_nc: Vec<(usize, usize)>,
    /// Kernel code `(base, length)`, mapped as [`rusnux_arch::map_ram_wx`] says.
    pub text: Option<(usize, usize)>,
    /// Read-only, non-executable parts of the kernel image, as `(base, length)` pairs.
    pub rodata: Vec<(usize, usize)>,
}

impl UserLayout {
    /// Creates a [`UserLayout`] with empty `extra_ram` and `normal_nc` lists.
    pub fn new(
        ram: (usize, usize),
        mmio: Vec<(usize, usize)>,
        text: Option<(usize, usize)>,
        rodata: Vec<(usize, usize)>,
    ) -> Self {
        Self {
            ram,
            extra_ram: Vec::new(),
            mmio,
            normal_nc: Vec::new(),
            text,
            rodata,
        }
    }
}

const SIZE: usize = 32 * 1024 * 1024;
const TABLES: usize = 256;
/// Inclusive base of the user window holding images, stacks and mappings.
pub const USER_BASE: usize = mmu::USER_WINDOW_BASE;
/// Exclusive end of the user window holding images, stacks and mappings.
pub const USER_END: usize = mmu::USER_WINDOW_END;
const USER_MIN_VA: usize = if USER_BASE < PAGE_SIZE {
    PAGE_SIZE
} else {
    USER_BASE
};
// Cached 32 MiB arenas returned by `Space::release_to_pmm`. Kept separate from
// `PMM::free_stack` because `FREE_STACK_CAP` (1024 frames = 4 MiB) is smaller
// than one arena and `alloc_contiguous` only bumps the cursor.
static FREE_ARENAS: IrqSafeSpinLock<Vec<usize>> = IrqSafeSpinLock::new(Vec::new());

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
    let cpu = smp::cpu_id();
    let base = current_root_pt_for(cpu);
    if !(USER_MIN_VA..USER_END).contains(&va)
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
        count: current_used_tables_for(cpu),
    };
    // SAFETY: The syscall runtime lock serializes updates to the current arena.
    let mut pt =
        unsafe { PageTableBuilder::new(base as *mut TranslationTable, VaBits::Bits39, &mut a) };
    let res = pt.map_user_page(va, pa, flags);
    set_used_tables_for(cpu, a.count);
    barrier::dsb_ish();
    tlbflush::tlb_flush_all();
    res.map_err(|_| ())
}

fn unmap_at(base: usize, count: usize, va: usize) -> Result<Option<usize>, ()> {
    if !(USER_MIN_VA..USER_END).contains(&va) || (va & (PAGE_SIZE - 1)) != 0 {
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
    if !(USER_MIN_VA..USER_END).contains(&va) || (va & (PAGE_SIZE - 1)) != 0 {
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
    let cpu = smp::cpu_id();
    unmap_at(current_root_pt_for(cpu), current_used_tables_for(cpu), va)
}

fn protect(va: usize, flags: PageFlags) -> Result<bool, ()> {
    let cpu = smp::cpu_id();
    protect_at(
        current_root_pt_for(cpu),
        current_used_tables_for(cpu),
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
    /// Takes an arena from the recycle pool when available, or from the frame allocator.
    pub fn allocate(layout: &UserLayout) -> Result<Self, Errno> {
        let in_ram = |base: usize| -> bool {
            let Some(arena_end) = base.checked_add(SIZE) else {
                return false;
            };
            core::iter::once(&layout.ram)
                .chain(&layout.extra_ram)
                .any(|&(start, len)| {
                    start
                        .checked_add(len)
                        .is_some_and(|end| base >= start && arena_end <= end)
                })
        };
        if let Some(base) = {
            let mut free = FREE_ARENAS.lock();
            free.iter().position(|&b| in_ram(b)).map(|i| free.swap_remove(i))
        } {
            return Ok(Self {
                base,
                tables: 0,
                heap: 0,
            });
        }
        let base = PMM
            .lock()
            .alloc_contiguous(SIZE / PAGE_SIZE)
            .ok_or(Errno::ENOMEM)? as usize;
        if !in_ram(base) {
            return Err(Errno::ENOMEM);
        }
        Ok(Self {
            base,
            tables: 0,
            heap: 0,
        })
    }

    /// Returns this inactive arena to the recycle pool for reuse by [`Self::allocate`].
    ///
    /// Does nothing if `self.base == 0` or if this arena is still active on any CPU.
    pub fn release_to_pmm(self) {
        if self.base == 0 || is_root_active_on_any_cpu(self.base) {
            return;
        }
        let mut free = FREE_ARENAS.lock();
        if !free.contains(&self.base) {
            free.push(self.base);
        }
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
        let window_disjoint = |&(base, len): &(usize, usize)| -> bool {
            if len == 0 {
                return false;
            }
            let Some(end) = base.checked_add(len) else {
                return false;
            };
            end <= USER_MIN_VA || base >= USER_END
        };
        let mut windows = layout
            .mmio
            .iter()
            .chain(&layout.normal_nc)
            .chain(&layout.extra_ram)
            .chain(core::iter::once(&layout.ram));
        if !windows.all(window_disjoint) {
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
        for &(base, len) in &layout.normal_nc {
            if (base | len) & (PAGE_SIZE - 1) != 0 {
                return Err(Errno::EINVAL);
            }
            let end = base.checked_add(len).ok_or(Errno::EINVAL)?;
            let mut va = base;
            while va < end {
                pt.map_page(va, va, PageFlags::normal_nc())
                    .map_err(|_| Errno::ENOMEM)?;
                va += PAGE_SIZE;
            }
        }
        for &(base, len) in &layout.extra_ram {
            pt.identity_map_ram(base, len).map_err(|_| Errno::ENOMEM)?;
        }
        let (start, len) = layout.ram;
        rusnux_arch::map_ram_wx(&mut pt, start, len, layout.text, &layout.rodata)?;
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
        self.sync_tables();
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

    /// Captures the current per-CPU page-table count when this `Space` is active
    /// on the calling CPU, preventing context switches from resetting allocations
    /// made via `map()`.
    pub fn sync_tables(&mut self) {
        let cpu = smp::cpu_id();
        if current_root_pt_for(cpu) == self.base {
            self.tables = current_used_tables_for(cpu);
        }
    }

    /// Switches the calling CPU to this address space.
    pub fn activate(&self) -> Result<(), Errno> {
        // SAFETY: Every constructed root has identical kernel RAM and MMIO mappings.
        if !unsafe { mmu_context::switch_mm(self.base) } {
            return Err(Errno::EIO);
        }
        let cpu = smp::cpu_id();
        set_current_root_pt_for(cpu, self.base);
        set_used_tables_for(cpu, self.tables);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_to_pmm_recycles_inactive_arena_and_skips_active_root() {
        let layout = UserLayout::new((0x4000_0000, 0x4000_0000), Vec::new(), None, Vec::new());
        let prev_root = ROOT_PT_PA.load(Ordering::Acquire);
        let base = 0x4200_0000;

        // Active root must never be recycled.
        ROOT_PT_PA.store(base, Ordering::Release);
        Space {
            base,
            tables: 0,
            heap: 0,
        }
        .release_to_pmm();
        assert!(!FREE_ARENAS.lock().contains(&base));

        // Inactive arena is recycled and returned by the next matching allocate().
        ROOT_PT_PA.store(prev_root, Ordering::Release);
        Space {
            base,
            tables: 0,
            heap: 0,
        }
        .release_to_pmm();
        let reused = Space::allocate(&layout).expect("should reuse released arena");
        assert_eq!(reused.base(), base);
    }

    #[test]
    fn release_to_pmm_skips_arena_active_on_secondary_cpu() {
        let base = 0x4400_0000;
        let prev_cpu1 = current_root_pt_for(1);
        set_current_root_pt_for(1, base);
        Space {
            base,
            tables: 0,
            heap: 0,
        }
        .release_to_pmm();
        assert!(!FREE_ARENAS.lock().contains(&base));
        set_current_root_pt_for(1, prev_cpu1);
    }
}
