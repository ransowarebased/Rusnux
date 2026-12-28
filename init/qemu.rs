use core::sync::atomic::{AtomicUsize, Ordering};

use rusnux_arch_aarch64::mmu::{
    self, build_tcr_el1, PageFlags, PageTableAllocator, PageTableBuilder, TranslationTable,
    VaBits, MAIR_DEFAULT, PAGE_SIZE,
};
use rusnux_arch_aarch64::{sysregs, usermode, IrqSafeSpinLock};
use rusnux_kernel_core::runtime::{self, DEFAULT_USER_STACK_PAGES, DEFAULT_USER_STACK_TOP};
use rusnux_kernel_core::{log_info, log_warn};

use super::RUNTIME;

// ===========================================================================
// Static page-table & EL0 backing pools (used on QEMU virt EL0 verification)
// ===========================================================================

const INIT_SMOKE_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/init_smoke.elf"));

const PT_POOL_COUNT: usize = 32;
const USER_PAGE_POOL_PAGES: usize = 64;

#[repr(C, align(4096))]
struct PtPool {
    tables: [TranslationTable; PT_POOL_COUNT],
}

struct PtPoolState {
    pool: PtPool,
    next: usize,
}

#[repr(C, align(4096))]
struct UserBackingPool {
    bytes: [u8; USER_PAGE_POOL_PAGES * PAGE_SIZE],
}

struct UserBackingState {
    pool: UserBackingPool,
    next: usize,
}

static PT_POOL: IrqSafeSpinLock<PtPoolState> = IrqSafeSpinLock::new(PtPoolState {
    pool: PtPool {
        tables: [const { TranslationTable::empty() }; PT_POOL_COUNT],
    },
    next: 0,
});

static USER_BACKING: IrqSafeSpinLock<UserBackingState> = IrqSafeSpinLock::new(UserBackingState {
    pool: UserBackingPool {
        bytes: [0u8; USER_PAGE_POOL_PAGES * PAGE_SIZE],
    },
    next: 0,
});

static ROOT_PT_PA: AtomicUsize = AtomicUsize::new(0);

struct StaticPtAlloc;

impl PageTableAllocator for StaticPtAlloc {
    fn alloc_table(&mut self) -> Option<*mut TranslationTable> {
        let mut state = PT_POOL.lock();
        if state.next >= PT_POOL_COUNT {
            return None;
        }
        let idx = state.next;
        state.next += 1;
        state.pool.tables[idx].zero();
        Some(core::ptr::addr_of_mut!(state.pool.tables[idx]))
    }
}

fn alloc_user_backing_page() -> Option<usize> {
    let mut state = USER_BACKING.lock();
    if state.next >= USER_PAGE_POOL_PAGES {
        return None;
    }
    let off = state.next * PAGE_SIZE;
    state.next += 1;
    // SAFETY: `off < USER_PAGE_POOL_PAGES * PAGE_SIZE` and incrementing `state.next`
    // ensures each returned page address is unique within `USER_BACKING`.
    let ptr = unsafe { state.pool.bytes.as_mut_ptr().add(off) };
    Some(ptr as usize)
}

fn map_user_page_cb(va: usize, pa: usize, flags: PageFlags) -> Result<(), ()> {
    let root_pa = ROOT_PT_PA.load(Ordering::Acquire);
    if root_pa == 0 {
        return Err(());
    }
    let mut alloc = StaticPtAlloc;
    // SAFETY: `root_pa` points to the live, page-aligned L0 translation table allocated
    // from `PT_POOL`, serialized while `RUNTIME` is locked.
    let mut pt = unsafe {
        PageTableBuilder::new(root_pa as *mut TranslationTable, VaBits::Bits39, &mut alloc)
    };
    pt.map_user_page(va, pa, flags).map_err(|_| ())?;
    sysregs::dsb_ish();
    sysregs::tlbi_vmalle1is();
    Ok(())
}

pub(super) fn run_el0_init_smoke() -> bool {
    let mut alloc = StaticPtAlloc;
    let Some(root_ptr) = alloc.alloc_table() else {
        log_warn!("el0", "failed to allocate root page table");
        return false;
    };
    let root_pa = root_ptr as usize;
    ROOT_PT_PA.store(root_pa, Ordering::Release);

    // SAFETY: `root_ptr` is a freshly zeroed, 4 KiB-aligned table from `PT_POOL`
    // and exclusively owned by `pt` for the duration of this block.
    let mut pt = unsafe { PageTableBuilder::new(root_ptr, VaBits::Bits39, &mut alloc) };

    // Identity-map QEMU virt MMIO peripherals (GICv2 0x0800_0000, PL011 0x0900_0000).
    if pt
        .identity_map_range(0x0800_0000, 0x0800_0000, PageFlags::mmio())
        .is_err()
    {
        log_warn!("el0", "MMIO identity map failed");
        return false;
    }
    // Identity-map DRAM (kernel + heap + DTB at 0x4800_0000) as EL1 Normal WB.
    if pt
        .identity_map_range(0x4000_0000, 0x4000_0000, PageFlags::kernel_rwx())
        .is_err()
    {
        log_warn!("el0", "RAM identity map failed");
        return false;
    }

    // Load static EL0 ELF64 into fresh physical backing frames mapped at 0x0040_0000+.
    // SAFETY: `alloc_user_backing_page` returns unique, writable, 4 KiB-aligned pages from
    // `USER_BACKING`, which are directly reachable pre-MMU during early boot.
    let loaded = match unsafe {
        runtime::load_elf_user_image_with_backing(
            INIT_SMOKE_ELF,
            &mut pt,
            DEFAULT_USER_STACK_TOP,
            DEFAULT_USER_STACK_PAGES,
            alloc_user_backing_page,
        )
    } {
        Ok(img) => img,
        Err(e) => {
            log_warn!("el0", "ELF64 load failed: {}", e);
            return false;
        }
    };

    let tcr = build_tcr_el1(VaBits::Bits39, 40);
    // SAFETY: `root_pa` identity-maps all active kernel code, stack, heap, DTB, and MMIO
    // regions required after enabling translation at EL1.
    let mmu_ok = unsafe { mmu::enable_mmu_el1(root_pa, tcr, MAIR_DEFAULT) };
    if !mmu_ok {
        log_warn!("el0", "MMU enable failed (CurrentEL != 1)");
        return false;
    }
    log_info!(
        "mmu",
        "EL1 MMU ENABLED (SCTLR_EL1=0x{:x} TTBR0=0x{:x} entry=0x{:x} sp=0x{:x})",
        sysregs::read_sctlr_el1(),
        root_pa,
        loaded.entry,
        loaded.stack_top
    );

    // Reserve remaining backing pool for EL0 brk()/mmap() syscalls.
    let (pool_base, pool_size) = {
        let mut state = USER_BACKING.lock();
        let used_pages = state.next;
        let rem_pages = USER_PAGE_POOL_PAGES.saturating_sub(used_pages);
        // SAFETY: `used_pages <= USER_PAGE_POOL_PAGES`, so `used_pages * PAGE_SIZE` is
        // in-bounds or one-past `state.pool.bytes`. Setting `state.next = USER_PAGE_POOL_PAGES`
        // prevents future `alloc_user_backing_page` calls from aliasing the handed-off tail.
        let base = unsafe { state.pool.bytes.as_mut_ptr().add(used_pages * PAGE_SIZE) } as usize;
        state.next = USER_PAGE_POOL_PAGES;
        (base, rem_pages * PAGE_SIZE)
    };

    {
        let mut guard = RUNTIME.lock();
        if let Some(ref mut rt) = *guard {
            let mmap_base = loaded.brk_base.saturating_add(0x10_0000);
            rt.set_map_page_cb(map_user_page_cb);
            // SAFETY: `[pool_base, pool_base + pool_size)` is the `'static`, 4 KiB-aligned,
            // identity-mapped tail of `USER_BACKING` detached under lock (`state.next` set
            // to `USER_PAGE_POOL_PAGES`), so it is writable, directly addressable, and unaliased.
            unsafe { rt.set_user_page_pool(pool_base, pool_size) };
            rt.reset_for_process(loaded.brk_base, mmap_base);
            rt.unwind_on_exit = true;
        }
    }

    log_info!("el0", "dropping to EL0t -> init-smoke...");
    // SAFETY: Running at EL1 with MMU enabled, `RUNTIME` initialized with `unwind_on_exit`,
    // and valid user-accessible ELF code and stack mapped at `loaded.entry` / `loaded.stack_top`.
    let exit_code = unsafe { usermode::enter_user_mode(loaded.entry, loaded.stack_top, 0) };
    if exit_code == 0 {
        log_info!("el0", "PASS init-smoke exited with code 0");
        true
    } else {
        log_warn!("el0", "FAIL init-smoke exited with code 0x{:x}", exit_code);
        false
    }
}
