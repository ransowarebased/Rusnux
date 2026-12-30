//! Private user address spaces for the single-core process runner (Linux `mm/memory.c`).
//! Keep pages in a bounded contiguous arena so fork can rebase its own tables.
//! Architecture differences sit behind `rusnux_arch::{mmu, mmu_context, pgalloc}`.
use crate::mm::pmm::PMM;
use crate::runtime::{self, DynamicLoadPlan, KernelSyscallRuntime, LoadedDynamicUserImage};
use core::sync::atomic::{AtomicUsize, Ordering};
use rusnux_arch::mmu::{
    self, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits, PAGE_SIZE,
};
use rusnux_arch::{barrier, cacheflush, mmu_context, pgalloc, tlbflush};
use rusnux_linux_compat::errno::Errno;

/// Physical address of the active user page-table root, shared with the boot mappings.
pub static ROOT_PT_PA: AtomicUsize = AtomicUsize::new(0);

/// Identity mappings retained across address space changes on the boot CPU.
pub struct UserLayout {
    /// Physical RAM base and length.
    pub ram: (usize, usize),
    /// Device windows discovered at boot, as (base, length) pairs.
    pub mmio: alloc::vec::Vec<(usize, usize)>,
    /// Executable kernel code (`.text`) range as `(base, length)`.
    ///
    /// Mapped read-only and executable via `identity_map_text`, while all
    /// remaining RAM in [`Self::ram`] is mapped via `identity_map_ram` (which is
    /// writable and non-executable on x86-64 for W^X enforcement).
    ///
    /// Callers must ensure the `.text` range does not share a 4 KiB page with
    /// writable data (`.data`, `.bss`, stack, or heap). On bare-metal/UEFI
    /// x86-64 targets, `text` must be `Some(...)`; passing `None` returns
    /// `Err(Errno::EINVAL)` instead of mapping kernel code non-executable.
    /// `None` is only accepted on non-x86 targets or hosted tests.
    pub text: Option<(usize, usize)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WxKind {
    Ram,
    Text,
}

fn map_ram_wx_ops(
    ram_base: usize,
    ram_len: usize,
    text: Option<(usize, usize)>,
    mut map: impl FnMut(WxKind, usize, usize) -> Result<(), mmu::MmuError>,
) -> Result<(), Errno> {
    let ram_end = ram_base.checked_add(ram_len).ok_or(Errno::EINVAL)?;
    let mask = PAGE_SIZE - 1;
    if (ram_base | ram_len) & mask != 0 {
        return Err(Errno::EINVAL);
    }
    let Some((text_base, text_len)) = text else {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        {
            let _ = &mut map;
            return Err(Errno::EINVAL);
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        {
            return map(WxKind::Ram, ram_base, ram_len).map_err(|_| Errno::ENOMEM);
        }
    };
    if text_len == 0 {
        return Err(Errno::EINVAL);
    }
    let text_raw_end = text_base.checked_add(text_len).ok_or(Errno::EINVAL)?;
    let text_start = text_base & !mask;
    let text_end = text_raw_end.checked_add(mask).ok_or(Errno::EINVAL)? & !mask;
    if text_start < ram_base || text_end > ram_end || text_start >= text_end {
        return Err(Errno::EINVAL);
    }
    if text_start > ram_base {
        map(WxKind::Ram, ram_base, text_start - ram_base).map_err(|_| Errno::ENOMEM)?;
    }
    map(WxKind::Text, text_start, text_end - text_start).map_err(|_| Errno::ENOMEM)?;
    if ram_end > text_end {
        map(WxKind::Ram, text_end, ram_end - text_end).map_err(|_| Errno::ENOMEM)?;
    }
    Ok(())
}

impl UserLayout {
    /// Identity-maps `[ram_base, ram_base + ram_len)` with W^X separation when
    /// `text` is provided.
    ///
    /// Splits the RAM window into up to three disjoint, page-aligned regions so
    /// architectures that reject overlapping mappings with different attributes
    /// (such as x86-64) never fail with `AlreadyMapped`:
    /// - `[ram_base, text_start)` via `identity_map_ram` (RW+NX on x86-64)
    /// - `[text_start, text_end)` via `identity_map_text` (RO+X)
    /// - `[text_end, ram_end)` via `identity_map_ram` (RW+NX on x86-64)
    ///
    /// When `text` is `Some`, its bounds are rounded outward to `PAGE_SIZE`
    /// boundaries and rejected if empty, overflowing, or outside the RAM window.
    /// Callers must ensure `.text` does not share a 4 KiB page with writable
    /// sections. On bare-metal/UEFI x86-64, `text == None` returns
    /// `Err(Errno::EINVAL)` rather than mapping kernel code non-executable.
    pub fn map_ram_wx<A: PageTableAllocator>(
        pt: &mut PageTableBuilder<'_, A>,
        ram_base: usize,
        ram_len: usize,
        text: Option<(usize, usize)>,
    ) -> Result<(), Errno> {
        map_ram_wx_ops(ram_base, ram_len, text, |kind, base, len| match kind {
            WxKind::Ram => pt.identity_map_ram(base, len),
            WxKind::Text => pt.identity_map_text(base, len),
        })
    }
}

const SIZE: usize = 32 * 1024 * 1024;
const TABLES: usize = 128;
/// Exclusive end of the user window holding images, stacks and mappings.
const USER_END: usize = 0x0800_0000;
static USED: AtomicUsize = AtomicUsize::new(0);

struct Alloc {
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

pub(crate) struct Space {
    pub(crate) base: usize,
    tables: usize,
    heap: usize,
}

impl Space {
    pub(crate) fn allocate(layout: &UserLayout) -> Result<Self, Errno> {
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

    pub(crate) fn load(
        &mut self,
        layout: &UserLayout,
        plan: &DynamicLoadPlan<'_>,
    ) -> Result<LoadedDynamicUserImage, Errno> {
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
        UserLayout::map_ram_wx(&mut pt, start, len, layout.text)?;
        let mut next = self.base + TABLES * PAGE_SIZE;
        // SAFETY: Every segment and stack page gets a distinct frame outside the table prefix.
        let img = unsafe {
            runtime::load_dynamic_elf_user_image_with_backing(plan, &mut pt, || {
                if next >= self.base + SIZE {
                    return None;
                }
                let pa = next;
                next += PAGE_SIZE;
                Some(pa)
            })
        }
        .map_err(|_| {
            if next >= self.base + SIZE {
                Errno::ENOMEM
            } else {
                Errno::ENOEXEC
            }
        })?;
        self.tables = alloc.count;
        self.heap = next;
        Ok(img)
    }

    pub(crate) fn install(
        &self,
        rt: &mut KernelSyscallRuntime,
        path: &str,
        img: &LoadedDynamicUserImage,
    ) {
        rt.commit_exec(path, img.image.brk_base);
        {
            let mut mm = rt.mm.lock();
            mm.vmm = img.mappings.clone();
            mm.vmm.va_limit = USER_END as u64;
        }
        // SAFETY: Only the unused tail is handed to the active runtime.
        unsafe {
            rt.set_user_page_pool(self.heap, self.base + SIZE - self.heap);
        }
        rt.set_map_page_cb(map);
        rt.set_unmap_page_cb(unmap);
        rt.set_protect_page_cb(protect);
    }

    /// Unmaps a single 4 KiB user page from this address space.
    #[allow(dead_code)]
    pub(crate) fn unmap(&self, va: usize) -> Result<Option<usize>, ()> {
        unmap_at(self.base, self.tables, va)
    }

    /// Updates permissions on an existing 4 KiB user page in this address space.
    #[allow(dead_code)]
    pub(crate) fn protect(&self, va: usize, writable: bool, executable: bool) -> Result<bool, ()> {
        protect_at(
            self.base,
            self.tables,
            va,
            PageFlags {
                writable,
                executable,
                ..PageFlags::user_ro()
            },
        )
    }

    pub(crate) fn copy_to(&mut self, child: &mut Self, used_end: usize) {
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
    pub(crate) fn sync_tables(&mut self) {
        if ROOT_PT_PA.load(Ordering::Acquire) == self.base {
            self.tables = USED.load(Ordering::Acquire);
        }
    }

    pub(crate) fn activate(&self) -> Result<(), Errno> {
        // SAFETY: Every constructed root has identical kernel RAM and MMIO mappings.
        if !unsafe { mmu_context::switch_mm(self.base) } {
            return Err(Errno::EIO);
        }
        ROOT_PT_PA.store(self.base, Ordering::Release);
        USED.store(self.tables, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn record_wx(
        ram_base: usize,
        ram_len: usize,
        text: Option<(usize, usize)>,
    ) -> Result<Vec<(WxKind, usize, usize)>, Errno> {
        let mut ops = Vec::new();
        map_ram_wx_ops(ram_base, ram_len, text, |kind, base, len| {
            ops.push((kind, base, len));
            Ok(())
        })?;
        Ok(ops)
    }

    #[test]
    fn map_ram_wx_splits_disjoint_segments_around_text() {
        let ram_base = 0x1000_0000;
        let ram_len = 0x0040_0000;
        let text_base = 0x1000_2000;
        let text_len = 0x0000_5000;
        let ops = record_wx(ram_base, ram_len, Some((text_base, text_len))).unwrap();
        assert_eq!(
            ops,
            vec![
                (WxKind::Ram, 0x1000_0000, 0x0000_2000),
                (WxKind::Text, 0x1000_2000, 0x0000_5000),
                (WxKind::Ram, 0x1000_7000, 0x003f_9000),
            ]
        );
        // Contiguous and strictly non-overlapping.
        let mut cursor = ram_base;
        for &(_, base, len) in &ops {
            assert_eq!(base, cursor);
            cursor += len;
        }
        assert_eq!(cursor, ram_base + ram_len);
    }

    #[test]
    fn map_ram_wx_rounds_subpage_text_and_handles_2m_straddle() {
        let ram_base = 0x1000_0000;
        let ram_len = 0x0040_0000;
        // Straddles the 2 MiB boundary at 0x1020_0000 with unaligned edges.
        let ops = record_wx(ram_base, ram_len, Some((0x101f_f100, 0x2e00))).unwrap();
        assert_eq!(
            ops,
            vec![
                (WxKind::Ram, 0x1000_0000, 0x001f_f000),
                (WxKind::Text, 0x101f_f000, 0x0000_3000),
                (WxKind::Ram, 0x1020_2000, 0x001f_e000),
            ]
        );
    }

    #[test]
    fn map_ram_wx_handles_edges_and_rejects_invalid_ranges() {
        let ram_base = 0x1000_0000;
        let ram_len = 0x0020_0000;
        assert_eq!(
            record_wx(ram_base, ram_len, Some((ram_base, 0x4000))).unwrap(),
            vec![
                (WxKind::Text, ram_base, 0x4000),
                (WxKind::Ram, ram_base + 0x4000, ram_len - 0x4000),
            ]
        );
        assert_eq!(
            record_wx(ram_base, ram_len, Some((ram_base + ram_len - 0x2000, 0x2000))).unwrap(),
            vec![
                (WxKind::Ram, ram_base, ram_len - 0x2000),
                (WxKind::Text, ram_base + ram_len - 0x2000, 0x2000),
            ]
        );
        assert_eq!(
            record_wx(ram_base, ram_len, Some((ram_base, ram_len))).unwrap(),
            vec![(WxKind::Text, ram_base, ram_len)]
        );
        assert_eq!(record_wx(ram_base, ram_len, Some((ram_base, 0))), Err(Errno::EINVAL));
        assert_eq!(
            record_wx(ram_base, ram_len, Some((ram_base - PAGE_SIZE, PAGE_SIZE))),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            record_wx(ram_base, ram_len, Some((ram_base + ram_len, PAGE_SIZE))),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            record_wx(ram_base, ram_len, Some((usize::MAX - 0x100, 0x200))),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            record_wx(ram_base + 1, ram_len, Some((ram_base + PAGE_SIZE, PAGE_SIZE))),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            record_wx(ram_base, ram_len, None).unwrap(),
            vec![(WxKind::Ram, ram_base, ram_len)]
        );
    }
}
