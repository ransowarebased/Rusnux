//! PMM-backed identity mappings for block-device boot.

use core::sync::atomic::Ordering;
use rusnux_arch_aarch64::mmu::{
    self, build_tcr_el1, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits,
    BLOCK_2M, MAIR_DEFAULT, PAGE_SIZE,
};
use rusnux_arch_aarch64::{barrier, sysreg, tlbflush};
use rusnux_kernel_core::mm::pmm::{PhysRegion, PMM};
use rusnux_kernel_core::{log_info, log_warn, platform_ops};

use crate::init::{BootMemory, ROOT_PT_PA};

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
        let pa = PMM.lock().alloc_frame()? as usize;
        // SAFETY: `PMM` returns unique, 4 KiB-aligned usable DDR frames located inside
        // the 2 MiB NormalWb identity-mapped window established before enabling MMU.
        unsafe {
            core::ptr::write_bytes(pa as *mut u8, 0, PAGE_SIZE);
        }
        Some(pa as *mut TranslationTable)
    }
}

/// Allocates a single physical frame from the global PMM for user mappings.
pub fn alloc_user_page_from_pmm() -> Option<usize> {
    PMM.lock().alloc_frame().map(|pa| pa as usize)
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
            let root_pa = ROOT_PT_PA.load(Ordering::Acquire);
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
        ROOT_PT_PA.store(self.root_pa, Ordering::Release);
        platform_ops::notify_mmu_enabled();
        log_info!(
            "mmu",
            "{}ON ttbr0=0x{:x} wb2m={} nc2m={} sctlr=0x{:x}",
            phase,
            self.root_pa,
            self.wb_blocks,
            self.nc_blocks,
            sysreg::read_sctlr_el1()
        );
        Ok(())
    }
}

/// Enables the early EL1 MMU using `memory` if not already enabled.
pub fn enable_early_mmu(memory: &BootMemory) {
    if !mmu::is_mmu_enabled() {
        if let Err(e) = Tables::prepare(memory).and_then(|t| t.activate("early ")) {
            log_warn!("mmu", "early setup failed: {}", e);
        }
    }
}

fn build_page_tables(memory: &BootMemory) -> Result<Tables, &'static str> {
    let mut alloc = PmmPtAlloc;
    let Some(root_ptr) = alloc.alloc_table() else {
        return Err("root PT alloc failed");
    };
    let root_pa = root_ptr as usize;

    // SAFETY: `root_ptr` is a freshly zeroed, 4 KiB-aligned L1 table from `PMM`.
    let mut pt = unsafe { PageTableBuilder::new(root_ptr, VaBits::Bits39, &mut alloc) };

    let mut mmio_ok = true;
    platform_ops::for_each_mmio(|base, size| {
        if mmio_ok && map_2m_range(&mut pt, base as u64, size as u64, PageFlags::mmio()).is_err() {
            mmio_ok = false;
        }
    });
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
            if !memory.reserved.iter().any(|r| r.overlaps(&block)) {
                pt.map_block_2m(addr as usize, addr as usize, PageFlags::kernel_rwx())
                    .map_err(|_| "RAM 2MiB map failed")?;
                wb_blocks += 1;
                mapped_bytes += BLOCK_2M as u64;
            }
            addr = addr.saturating_add(BLOCK_2M as u64);
        }
    }

    for r in [memory.image, memory.dtb] {
        if r.size > 0 {
            wb_blocks += map_2m_range(&mut pt, r.base, r.size, PageFlags::kernel_rwx())
                .map_err(|()| "kernel image or DTB map failed")?;
        }
    }
    let mut nc_blocks = 0usize;
    let mut nc_ok = true;
    platform_ops::for_each_non_cacheable(|base, size| {
        if !nc_ok {
            return;
        }
        match map_2m_range(&mut pt, base as u64, size as u64, PageFlags::normal_nc()) {
            Ok(n) => nc_blocks += n,
            Err(()) => nc_ok = false,
        }
    });
    if !nc_ok {
        return Err("non-cacheable map failed");
    }
    if pt.translate(root_pa).is_none() || pt.translate(memory.image.base as usize).is_none() {
        return Err("PT sanity translate failed");
    }
    Ok(Tables {
        root_pa,
        wb_blocks,
        nc_blocks,
    })
}
