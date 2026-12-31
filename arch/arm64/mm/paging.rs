//! PMM-backed identity mappings for block-device boot.

use core::sync::atomic::{AtomicPtr, Ordering};
use rusnux_arch_aarch64::mmu::{
    self, build_tcr_el1, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits,
    BLOCK_2M, MAIR_DEFAULT, PAGE_SIZE,
};
use rusnux_arch_aarch64::{barrier, sysreg, tlbflush};

use crate::init::{load_root_pt_pa, store_root_pt_pa, BootMemory, PhysRegion};

/// Platform and PMM hooks registered by the kernel image at boot.
pub struct PagingHooks {
    /// Allocates a single 4 KiB physical frame from the global PMM.
    pub alloc_frame: fn() -> Option<u64>,
    /// Logs an informational message.
    pub log_info: fn(&'static str, core::fmt::Arguments<'_>),
    /// Logs a warning message.
    pub log_warn: fn(&'static str, core::fmt::Arguments<'_>),
    /// Notifies the platform layer that the early kernel MMU is now active.
    pub notify_mmu_enabled: fn(),
    /// Iterates MMIO ranges `(base, size)` to identity-map.
    pub for_each_mmio: fn(&mut dyn FnMut(usize, usize)),
    /// Iterates reserved non-cacheable ranges `(base, size)` to identity-map.
    pub for_each_non_cacheable: fn(&mut dyn FnMut(usize, usize)),
}

static PAGING_HOOKS: AtomicPtr<PagingHooks> = AtomicPtr::new(core::ptr::null_mut());

/// Installs the immutable paging callbacks for the lifetime of the kernel.
pub fn register_hooks(hooks: &'static PagingHooks) {
    PAGING_HOOKS.store(core::ptr::from_ref(hooks).cast_mut(), Ordering::Release);
}

#[inline]
fn hooks() -> Option<&'static PagingHooks> {
    let ptr = PAGING_HOOKS.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `register_hooks` accepts only `'static` immutable hooks.
        Some(unsafe { &*ptr })
    }
}

/// Max 2 MiB DDR blocks identity-mapped (1 GiB cap keeps table count small and boot fast).
const MAX_RAM_MAP_BYTES: u64 = 0x4000_0000;
#[inline]
fn align_down_u64(v: u64, align: u64) -> u64 {
    v & !(align - 1)
}

#[inline]
fn align_up_u64(v: u64, align: u64) -> u64 {
    v.saturating_add(align - 1) & !(align - 1)
}

/// PMM-backed page-table allocator for early identity and user mappings.
#[derive(Default)]
pub struct PmmPtAlloc;

impl PageTableAllocator for PmmPtAlloc {
    fn alloc_table(&mut self) -> Option<*mut TranslationTable> {
        let pa = alloc_user_page_from_pmm()?;
        // SAFETY: The frame allocator returns unique, 4 KiB-aligned usable DDR frames located
        // inside the 2 MiB NormalWb identity-mapped window established before enabling MMU.
        unsafe {
            core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE);
        }
        Some(pa as *mut TranslationTable)
    }
}

/// Allocates a single physical frame from the registered PMM hook for user mappings.
pub fn alloc_user_page_from_pmm() -> Option<usize> {
    hooks().and_then(|h| (h.alloc_frame)()).map(|pa| pa as usize)
}

/// Maps `[base, base + size)` rounded to 2 MiB blocks with `flags`.
fn map_2m_range<A: PageTableAllocator>(
    pt: &mut PageTableBuilder<'_, A>,
    base: u64,
    size: u64,
    flags: PageFlags,
) -> Result<usize, ()> {
    let start = align_down_u64(base, BLOCK_2M as u64);
    let end = align_up_u64(base.saturating_add(size), BLOCK_2M as u64);
    let mut addr = start;
    let mut count = 0usize;
    while addr < end {
        pt.map_block_2m(addr as usize, addr as usize, flags)
            .map_err(|_| ())?;
        addr = addr.saturating_add(BLOCK_2M as u64);
        count += 1;
    }
    Ok(count)
}

/// Prepared identity-mapping tables ready to activate on EL1.
pub struct Tables {
    /// Physical address of the root translation table.
    pub root_pa: usize,
    wb_blocks: usize,
    nc_blocks: usize,
}

impl Tables {
    /// Prepares identity-mapping tables or reuses the already active kernel root.
    pub fn prepare(memory: &BootMemory) -> Result<Self, &'static str> {
        if mmu::is_mmu_enabled() {
            let root_pa = load_root_pt_pa();
            if root_pa == 0 {
                return Err("no kernel-owned translation tables");
            }
            return Ok(Self {
                root_pa,
                wb_blocks: 0,
                nc_blocks: 0,
            });
        }
        build_page_tables(memory)
    }

    /// Activates these translation tables on EL1 or flushes TLBs if already live.
    pub fn activate(&self, phase: &str) -> Result<(), &'static str> {
        if mmu::is_mmu_enabled() {
            // Publish newly installed user mappings on the already live kernel root.
            barrier::dsb_ish();
            tlbflush::tlbi_vmalle1is();
            return Ok(());
        }
        let tcr = build_tcr_el1(VaBits::Bits39, 40);
        // SAFETY: The private constructor maps the kernel, boot RAM, DTB and board windows.
        if !unsafe { mmu::enable_mmu_el1(self.root_pa, tcr, MAIR_DEFAULT) } {
            return Err("enable_mmu_el1 returned false");
        }
        store_root_pt_pa(self.root_pa);
        if let Some(h) = hooks() {
            (h.notify_mmu_enabled)();
            (h.log_info)(
                "mmu",
                format_args!(
                    "{}ON ttbr0=0x{:x} wb2m={} nc2m={} sctlr=0x{:x}",
                    phase,
                    self.root_pa,
                    self.wb_blocks,
                    self.nc_blocks,
                    sysreg::read_sctlr_el1()
                ),
            );
        }
        Ok(())
    }
}

/// Enables the early EL1 MMU using `memory` if not already enabled.
pub fn enable_early_mmu(memory: &BootMemory) {
    if !mmu::is_mmu_enabled() {
        if let Err(e) = Tables::prepare(memory).and_then(|t| t.activate("early ")) {
            if let Some(h) = hooks() {
                (h.log_warn)("mmu", format_args!("early setup failed: {}", e));
            }
        }
    }
}

/// Maps a single 2 MiB-aligned block with W^X enforcement: blocks disjoint from
/// `text` stay a single 2 MiB `RW+NX` block, while blocks overlapping `text`
/// are split into 4 KiB pages (`RO+X` for `text`, `RW+NX` for non-text bytes).
fn map_2m_block_wx<A: PageTableAllocator>(
    pt: &mut PageTableBuilder<'_, A>,
    addr: u64,
    text: PhysRegion,
) -> Result<(), &'static str> {
    let block = PhysRegion::new(addr, BLOCK_2M as u64);
    if !block.overlaps(&text) {
        pt.map_block_2m(addr as usize, addr as usize, PageFlags::kernel_rw())
            .map_err(|_| "RAM 2MiB map failed")?;
        return Ok(());
    }
    let ov_start = block.base.max(text.base);
    let ov_end = block.end().min(text.end());
    if ov_start > block.base {
        pt.identity_map_ram(block.base as usize, (ov_start - block.base) as usize)
            .map_err(|_| "RAM pre-text map failed")?;
    }
    pt.identity_map_text(ov_start as usize, (ov_end - ov_start) as usize)
        .map_err(|_| "kernel text map failed")?;
    if block.end() > ov_end {
        pt.identity_map_ram(ov_end as usize, (block.end() - ov_end) as usize)
            .map_err(|_| "RAM post-text map failed")?;
    }
    Ok(())
}

fn build_page_tables(memory: &BootMemory) -> Result<Tables, &'static str> {
    if memory.text.size == 0 {
        return Err("kernel text region empty");
    }
    let text_start = align_down_u64(memory.text.base, PAGE_SIZE as u64);
    let text_end = align_up_u64(
        memory.text.base.saturating_add(memory.text.size),
        PAGE_SIZE as u64,
    );
    if text_end <= text_start {
        return Err("kernel text region overflow");
    }
    let text_region = PhysRegion::new(text_start, text_end - text_start);

    let mut alloc = PmmPtAlloc;
    let Some(root_ptr) = alloc.alloc_table() else {
        return Err("root PT alloc failed");
    };
    let root_pa = root_ptr as usize;

    // SAFETY: `root_ptr` is a freshly zeroed, 4 KiB-aligned L1 table from `PMM`.
    let mut pt = unsafe { PageTableBuilder::new(root_ptr, VaBits::Bits39, &mut alloc) };

    let mut mmio_ok = true;
    if let Some(h) = hooks() {
        (h.for_each_mmio)(&mut |base, size| {
            if mmio_ok
                && map_2m_range(&mut pt, base as u64, size as u64, PageFlags::mmio()).is_err()
            {
                mmio_ok = false;
            }
        });
    }
    if !mmio_ok {
        return Err("MMIO map failed");
    }

    let mut wb_blocks = 0usize;
    let mut mapped_bytes = 0u64;
    for r in &memory.ram {
        let mut addr = align_down_u64(r.base, BLOCK_2M as u64);
        let end = align_up_u64(r.base.saturating_add(r.size), BLOCK_2M as u64);
        while addr < end && mapped_bytes < MAX_RAM_MAP_BYTES {
            let block = PhysRegion::new(addr, BLOCK_2M as u64);
            if !memory.reserved.iter().any(|r| r.overlaps(&block))
                && pt.translate(addr as usize).is_none()
            {
                map_2m_block_wx(&mut pt, addr, text_region)?;
                wb_blocks += 1;
                mapped_bytes += BLOCK_2M as u64;
            }
            addr = addr.saturating_add(BLOCK_2M as u64);
        }
    }

    for r in [memory.image, memory.dtb] {
        if r.size > 0 {
            let mut addr = align_down_u64(r.base, BLOCK_2M as u64);
            let end = align_up_u64(r.base.saturating_add(r.size), BLOCK_2M as u64);
            while addr < end {
                if pt.translate(addr as usize).is_none() {
                    map_2m_block_wx(&mut pt, addr, text_region)?;
                    wb_blocks += 1;
                }
                addr = addr.saturating_add(BLOCK_2M as u64);
            }
        }
    }
    let mut nc_blocks = 0usize;
    let mut nc_ok = true;
    if let Some(h) = hooks() {
        (h.for_each_non_cacheable)(&mut |base, size| {
            if !nc_ok {
                return;
            }
            match map_2m_range(&mut pt, base as u64, size as u64, PageFlags::normal_nc()) {
                Ok(n) => nc_blocks += n,
                Err(()) => nc_ok = false,
            }
        });
    }
    if !nc_ok {
        return Err("non-cacheable map failed");
    }
    if pt.translate(root_pa).is_none()
        || pt.translate(memory.image.base as usize).is_none()
        || pt.translate(memory.text.base as usize).is_none()
    {
        return Err("PT sanity translate failed");
    }
    Ok(Tables {
        root_pa,
        wb_blocks,
        nc_blocks,
    })
}
