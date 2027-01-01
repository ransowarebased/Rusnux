//! PMM-backed identity mappings for block-device boot.

use rusnux_arch::{barrier, sysreg, tlbflush, KernelSegments, WxKind};
use rusnux_arch_aarch64::mmu::{
    MmuError, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits, BLOCK_2M,
    MAIR_DEFAULT, PAGE_SIZE,
};
use rusnux_kernel_core::mm::pmm::PMM;
use rusnux_kernel_core::{kernel_root_pt, log_info, log_warn, platform_ops, set_kernel_root_pt};

use crate::init::{BootMemory, PhysRegion};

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

/// Allocates a single physical frame from the PMM for user mappings.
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
        if rusnux_arch::mmu::is_mmu_enabled() {
            let root_pa = kernel_root_pt();
            if root_pa == 0 {
                return Err("no kernel-owned translation tables");
            }
            return Ok(Self {
                root_pa,
                wb_blocks: 0,
                nc_blocks: 0,
            });
        }
        let mut alloc = PmmPtAlloc;
        let root = alloc.alloc_table().ok_or("root PT alloc failed")?;
        // SAFETY: `root` is a freshly zeroed, 4 KiB-aligned L1 table from `PMM`.
        let mut pt = unsafe { PageTableBuilder::new(root, VaBits::Bits39, &mut alloc) };
        let (wb_blocks, nc_blocks) = map_kernel(
            &mut pt,
            memory,
            |f| platform_ops::for_each_mmio(f),
            |f| platform_ops::for_each_non_cacheable(f),
        )?;
        if pt.translate(root as usize).is_none() {
            return Err("PT sanity translate failed");
        }
        Ok(Self {
            root_pa: root as usize,
            wb_blocks,
            nc_blocks,
        })
    }

    /// Activates these translation tables on EL1 or flushes TLBs if already live.
    pub fn activate(&self, phase: &str) -> Result<(), &'static str> {
        use rusnux_arch::mmu;
        if mmu::is_mmu_enabled() {
            // Publish newly installed user mappings on the already live kernel root.
            barrier::dsb_ish();
            tlbflush::tlbi_vmalle1is();
            return Ok(());
        }
        let tcr = mmu::build_tcr_el1(mmu::VaBits::Bits39, 40);
        // SAFETY: The private constructor maps the kernel, boot RAM, DTB and board windows.
        if !unsafe { mmu::enable_mmu_el1(self.root_pa, tcr, MAIR_DEFAULT) } {
            return Err("enable_mmu_el1 returned false");
        }
        set_kernel_root_pt(self.root_pa);
        #[cfg(all(target_arch = "aarch64", target_os = "none"))]
        rusnux_arch_aarch64::smp::publish_secondary_mmu(self.root_pa, tcr, MAIR_DEFAULT);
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
        crate::ptdump::check_wx()
    }
}

/// Enables the early EL1 MMU using `memory` if not already enabled.
pub fn enable_early_mmu(memory: &BootMemory) {
    if !rusnux_arch::mmu::is_mmu_enabled() {
        if let Err(e) = Tables::prepare(memory).and_then(|t| t.activate("early ")) {
            log_warn!("mmu", "early setup failed: {}", e);
        }
    }
}

/// Maps the 2 MiB block at `addr`: one `RW+NX` block, or 4 KiB pages where a
/// read-only kernel segment overlaps it.
fn map_2m_block_wx<A: PageTableAllocator>(
    pt: &mut PageTableBuilder<'_, A>,
    addr: u64,
    segments: &KernelSegments,
) -> Result<(), MmuError> {
    segments.split(addr as usize, BLOCK_2M, |kind, base, len| match kind {
        WxKind::Ram => pt.identity_map_ram(base, len),
        WxKind::Text => pt.identity_map_text(base, len),
        WxKind::Rodata => pt.identity_map_rodata(base, len),
    })
}

/// Fills `pt` with the device windows, RAM, image and DTB of `memory` (Linux
/// `map_kernel` and `map_mem`). Returns the cacheable and the non-cacheable
/// 2 MiB block counts.
fn map_kernel<A: PageTableAllocator>(
    pt: &mut PageTableBuilder<'_, A>,
    memory: &BootMemory,
    for_each_mmio: impl FnOnce(&mut dyn FnMut(usize, usize)),
    for_each_non_cacheable: impl FnOnce(&mut dyn FnMut(usize, usize)),
) -> Result<(usize, usize), &'static str> {
    let range = |r: &PhysRegion| (r.base as usize, r.size as usize);
    let segments = KernelSegments::new(Some(range(&memory.text)), &[range(&memory.rodata)])
        .map_err(|_| "invalid kernel text or rodata region")?;

    let mut mmio_ok = true;
    for_each_mmio(&mut |base, size| {
        mmio_ok = mmio_ok && map_2m_range(pt, base as u64, size as u64, PageFlags::mmio()).is_ok();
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
            if !memory.reserved.iter().any(|r| r.overlaps(&block))
                && pt.translate(addr as usize).is_none()
            {
                map_2m_block_wx(pt, addr, &segments).map_err(|_| "RAM map failed")?;
                wb_blocks += 1;
                mapped_bytes += BLOCK_2M as u64;
            }
            addr = addr.saturating_add(BLOCK_2M as u64);
        }
    }

    for r in [memory.image, memory.dtb, memory.initrd] {
        if r.size > 0 {
            let mut addr = align_down_u64(r.base, BLOCK_2M as u64);
            let end = align_up_u64(r.base.saturating_add(r.size), BLOCK_2M as u64);
            while addr < end {
                if pt.translate(addr as usize).is_none() {
                    map_2m_block_wx(pt, addr, &segments).map_err(|_| "image map failed")?;
                    wb_blocks += 1;
                }
                addr = addr.saturating_add(BLOCK_2M as u64);
            }
        }
    }
    let mut nc_blocks = 0usize;
    let mut nc_ok = true;
    for_each_non_cacheable(&mut |base, size| {
        if !nc_ok {
            return;
        }
        match map_2m_range(pt, base as u64, size as u64, PageFlags::normal_nc()) {
            Ok(n) => nc_blocks += n,
            Err(()) => nc_ok = false,
        }
    });
    if !nc_ok {
        return Err("non-cacheable map failed");
    }
    if [memory.image, memory.text, memory.rodata]
        .iter()
        .any(|r| pt.translate(r.base as usize).is_none())
    {
        return Err("PT sanity translate failed");
    }
    Ok((wb_blocks, nc_blocks))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;
    use rusnux_arch_aarch64::mmu::pte_flags_in;

    const RX: Option<(bool, bool, bool)> = Some((true, false, true));
    const RO: Option<(bool, bool, bool)> = Some((true, false, false));
    const RW: Option<(bool, bool, bool)> = Some((true, true, false));

    /// Heap-backed tables that stay alive with the test.
    #[derive(Default)]
    struct Arena(Vec<*mut TranslationTable>);

    impl PageTableAllocator for Arena {
        fn alloc_table(&mut self) -> Option<*mut TranslationTable> {
            let table = Box::into_raw(Box::new(TranslationTable::empty()));
            self.0.push(table);
            Some(table)
        }
    }

    impl Drop for Arena {
        fn drop(&mut self) {
            for &table in &self.0 {
                // SAFETY: Every pointer came from `Box::into_raw` above, once.
                drop(unsafe { Box::from_raw(table) });
            }
        }
    }

    /// 128 MiB of RAM at 1 GiB with the image straddling a 2 MiB boundary.
    fn memory() -> BootMemory {
        BootMemory {
            image: PhysRegion::new(0x4018_0000, 0x0100_0000),
            text: PhysRegion::new(0x4018_0000, 0x000a_0000),
            rodata: PhysRegion::new(0x4022_0000, 0x0004_1000),
            ram: vec![PhysRegion::new(0x4000_0000, 0x0800_0000)],
            reserved: Vec::new(),
            dtb: PhysRegion::new(0x4700_0000, 0x1_0000),
            initrd: PhysRegion::default(),
        }
    }

    #[test]
    fn kernel_map_enforces_wx_on_every_page_of_the_image() {
        let mut arena = Arena::default();
        let root = arena.alloc_table().unwrap();
        // SAFETY: `root` is a zeroed, aligned table owned by `arena`.
        let mut pt = unsafe { PageTableBuilder::new(root, VaBits::Bits39, &mut arena) };
        let memory = memory();
        let (wb, nc) = map_kernel(
            &mut pt,
            &memory,
            |f| f(0x0900_0000, 0x1000),
            |f| f(0x5000_0000, 0x0020_0000),
        )
        .unwrap();
        assert_eq!((wb, nc), (64, 1));

        // SAFETY: `root` heads the 39-bit tree owned by `arena`.
        let flags = |va: u64| unsafe { pte_flags_in(root, va as usize) };
        for va in (0x4000_0000..0x4120_0000u64).step_by(PAGE_SIZE) {
            let page = PhysRegion::new(va, PAGE_SIZE as u64);
            let expected = if page.overlaps(&memory.text) {
                RX
            } else if page.overlaps(&memory.rodata) {
                RO
            } else {
                RW
            };
            assert_eq!(flags(va), expected, "va={va:#x}");
        }
        assert_eq!(flags(0x0900_0000), RW);
        assert_eq!(flags(0x5000_0000), RW);
        assert_eq!(flags(0x4800_0000), None);
    }

    #[test]
    fn kernel_map_refuses_an_image_without_read_only_segments() {
        for broken in [
            BootMemory {
                text: PhysRegion::new(0x4018_0000, 0),
                ..memory()
            },
            BootMemory {
                rodata: PhysRegion::new(0x4022_0000, 0),
                ..memory()
            },
            BootMemory {
                rodata: memory().text,
                ..memory()
            },
        ] {
            let mut arena = Arena::default();
            let root = arena.alloc_table().unwrap();
            // SAFETY: `root` is a zeroed, aligned table owned by `arena`.
            let mut pt = unsafe { PageTableBuilder::new(root, VaBits::Bits39, &mut arena) };
            assert!(map_kernel(&mut pt, &broken, |_| {}, |_| {}).is_err());
        }
    }
}
