//! Private TTBR0 roots for the single-core initramfs process runner.
//! Keep pages in a bounded contiguous arena so fork can rebase its own tables.
use crate::elf::Elf64Image;
use crate::mm::pmm::PMM;
use crate::runtime::{
    self, DynamicLoadPlan, KernelSyscallRuntime, LoadedDynamicUserImage,
};
use core::sync::atomic::{AtomicUsize, Ordering};
use rusnux_arch_aarch64::mmu::{
    self, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits, PAGE_SIZE,
};
use rusnux_arch_aarch64::{sysregs, usermode};
use rusnux_linux_compat::errno::Errno;

/// Physical address of the active TTBR0 root, shared with the boot mappings.
pub static ROOT_PT_PA: AtomicUsize = AtomicUsize::new(0);

/// Identity mappings retained across address space changes on the boot CPU.
pub struct UserLayout {
    /// Physical RAM base and length.
    pub ram: (usize, usize),
    /// Device windows discovered at boot, as (base, length) pairs.
    pub mmio: alloc::vec::Vec<(usize, usize)>,
}

const SIZE: usize = 16 * 1024 * 1024;
const TABLES: usize = 128;
const STACK: u64 = 0x07f0_0000;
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
    if !(PAGE_SIZE..0x0800_0000).contains(&va)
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
    sysregs::dsb_ish();
    sysregs::tlbi_vmalle1is();
    res.map_err(|_| ())
}

fn unmap_at(base: usize, count: usize, va: usize) -> Result<Option<usize>, ()> {
    if !(PAGE_SIZE..0x0800_0000).contains(&va) || (va & (PAGE_SIZE - 1)) != 0 {
        return Err(());
    }
    let mut a = Alloc { base, count };
    // SAFETY: Caller serializes updates to `base`; `unmap_user_page` never allocates.
    let mut pt =
        unsafe { PageTableBuilder::new(base as *mut TranslationTable, VaBits::Bits39, &mut a) };
    let res = pt.unmap_user_page(va);
    sysregs::dsb_ish();
    sysregs::tlbi_vaae1is(va);
    res.map_err(|_| ())
}

fn protect_at(
    base: usize,
    count: usize,
    va: usize,
    writable: bool,
    executable: bool,
) -> Result<bool, ()> {
    if !(PAGE_SIZE..0x0800_0000).contains(&va) || (va & (PAGE_SIZE - 1)) != 0 {
        return Err(());
    }
    let flags = PageFlags {
        writable,
        executable,
        user: true,
        global: false,
        attr: mmu::MemAttr::NormalWb,
    };
    let mut a = Alloc { base, count };
    // SAFETY: Caller serializes updates to `base`; `protect_user_page` never allocates.
    let mut pt =
        unsafe { PageTableBuilder::new(base as *mut TranslationTable, VaBits::Bits39, &mut a) };
    let res = pt.protect_user_page(va, flags);
    sysregs::dsb_ish();
    sysregs::tlbi_vaae1is(va);
    if executable {
        sysregs::icache_inv_all();
    }
    res.map_err(|_| ())
}

fn unmap(va: usize) -> Result<Option<usize>, ()> {
    unmap_at(ROOT_PT_PA.load(Ordering::Acquire), USED.load(Ordering::Acquire), va)
}

fn protect(va: usize, writable: bool, executable: bool) -> Result<bool, ()> {
    protect_at(
        ROOT_PT_PA.load(Ordering::Acquire),
        USED.load(Ordering::Acquire),
        va,
        writable,
        executable,
    )
}

pub(super) struct Space {
    pub(super) base: usize,
    tables: usize,
    heap: usize,
}

impl Space {
    pub(super) fn allocate(layout: &UserLayout) -> Result<Self, Errno> {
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

    pub(super) fn load(
        &mut self,
        layout: &UserLayout,
        bytes: &[u8],
        path: &str,
        argv: &[&str],
        envp: &[&str],
    ) -> Result<LoadedDynamicUserImage, Errno> {
        let elf = Elf64Image::parse(bytes).map_err(|_| Errno::ENOEXEC)?;
        let segments = elf.load_segments();
        if elf.is_pie()
            || elf.interp().is_some()
            || segments.is_empty()
            || !segments.iter().any(|p| {
                p.is_executable() && (p.p_vaddr..p.p_vaddr + p.p_memsz).contains(&elf.entry())
            })
            || segments
                .iter()
                .any(|p| p.p_vaddr < PAGE_SIZE as u64 || p.p_vaddr + p.p_memsz > 0x0200_0000)
        {
            return Err(Errno::ENOEXEC);
        }
        let mut alloc = Alloc {
            base: self.base,
            count: 0,
        };
        let root = alloc.alloc_table().ok_or(Errno::ENOMEM)?;
        // SAFETY: This is a fresh root in an inactive arena.
        let mut pt = unsafe { PageTableBuilder::new(root, VaBits::Bits39, &mut alloc) };
        for &(base, len) in &layout.mmio {
            pt.identity_map_mmio(base, len).map_err(|_| Errno::ENOMEM)?;
        }
        let (start, len) = layout.ram;
        pt.identity_map_ram(start, len).map_err(|_| Errno::ENOMEM)?;
        let mut random = [0; 16];
        crate::rng::fill_random(&mut random);
        let plan = DynamicLoadPlan {
            exe_bytes: bytes,
            exe_load_bias: 0,
            interp_bytes: None,
            interp_load_bias: 0,
            stack_top: STACK,
            stack_pages: 128,
            argv,
            envp,
            execfn: path,
            random,
            uid: 0,
            gid: 0,
        };
        let mut next = self.base + TABLES * PAGE_SIZE;
        // SAFETY: Every segment and stack page gets a distinct frame outside the table prefix.
        let img = unsafe {
            runtime::load_dynamic_elf_user_image_with_backing(&plan, &mut pt, || {
                if next >= self.base + SIZE {
                    return None;
                }
                let pa = next;
                next += PAGE_SIZE;
                Some(pa)
            })
        }
        .map_err(|_| Errno::ENOEXEC)?;
        self.tables = alloc.count;
        self.heap = next;
        Ok(img)
    }

    pub(super) fn install(
        &self,
        rt: &mut KernelSyscallRuntime,
        path: &str,
        img: &LoadedDynamicUserImage,
    ) {
        rt.commit_exec(path, img.image.brk_base);
        // SAFETY: Only the unused tail is handed to the active runtime.
        unsafe {
            rt.set_user_page_pool(self.heap, self.base + SIZE - self.heap);
        }
        rt.set_map_page_cb(map);
        rt.set_unmap_page_cb(unmap);
        rt.set_protect_page_cb(protect);
    }

    /// Unmaps a single 4 KiB L3 user page from this address space.
    #[allow(dead_code)]
    pub(super) fn unmap(&self, va: usize) -> Result<Option<usize>, ()> {
        unmap_at(self.base, self.tables, va)
    }

    /// Updates permissions on an existing 4 KiB L3 user page in this address space.
    #[allow(dead_code)]
    pub(super) fn protect(&self, va: usize, writable: bool, executable: bool) -> Result<bool, ()> {
        protect_at(self.base, self.tables, va, writable, executable)
    }

    pub(super) fn copy_to(&mut self, child: &mut Self, used_end: usize) {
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
            let tables =
                core::slice::from_raw_parts_mut(child.base as *mut TranslationTable, self.tables);
            for table in tables {
                for d in &mut table.entries {
                    let old = d.addr();
                    if d.is_table() && (self.base..self.base + SIZE).contains(&old) {
                        d.0 = d.0 - old as u64 + (child.base + (old - self.base)) as u64;
                    }
                }
            }
        }
    }

    /// Captures the current page-table count from `USED` when this `Space` is active,
    /// preventing context switches from resetting allocations made via `map()`.
    pub(super) fn sync_tables(&mut self) {
        if ROOT_PT_PA.load(Ordering::Acquire) == self.base {
            self.tables = USED.load(Ordering::Acquire);
        }
    }

    pub(super) fn activate(&self) -> Result<(), Errno> {
        // SAFETY: Every constructed root has identical kernel RAM and MMIO mappings.
        unsafe {
            if mmu::is_mmu_enabled() {
                usermode::set_user_ttbr0(self.base as u64, 0);
            } else if !mmu::enable_mmu_el1(
                self.base,
                mmu::build_tcr_el1(VaBits::Bits39, 40),
                mmu::MAIR_DEFAULT,
            ) {
                return Err(Errno::EIO);
            }
        }
        sysregs::icache_inv_all();
        ROOT_PT_PA.store(self.base, Ordering::Release);
        USED.store(self.tables, Ordering::Release);
        Ok(())
    }
}
