//! Boot an EL0 ELF64 image loaded from initramfs using statically allocated backing pages.

use crate::memory::{map_user_page_cb, sections};
use crate::ptdump;
use crate::platform;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

use rusnux_arch::mmu::{
    self, PageTableAllocator, PageTableBuilder, TranslationTable, VaBits, PAGE_SIZE,
};
use rusnux_arch::{barrier, cacheflush, usermode};
use rusnux_kernel_core::runtime::{self, DEFAULT_USER_STACK_PAGES, DEFAULT_USER_STACK_TOP};
use rusnux_kernel_core::{
    kernel_root_pt, log_info, log_warn, set_current_root_pt, set_kernel_root_pt,
    switch_to_kernel_root,
};

use super::RUNTIME;

// ===========================================================================
// Static page-table & EL0 backing pools (used on QEMU virt EL0 verification)
// ===========================================================================

const PT_POOL_COUNT: usize = 32;
const USER_PAGE_POOL_PAGES: usize = 64;

/// Static storage handed out one page at a time as raw pointers.
///
/// Only `next` is shared. No reference ever covers `slots`, because creating one
/// would invalidate the pointers to pages already in use.
#[repr(C, align(4096))]
struct PagePool<T, const N: usize> {
    slots: UnsafeCell<[T; N]>,
    next: AtomicUsize,
}

// SAFETY: `next` gives each slot to a single caller, which then owns it.
unsafe impl<T: Send, const N: usize> Sync for PagePool<T, N> {}

impl<T, const N: usize> PagePool<T, N> {
    const fn new(slots: [T; N]) -> Self {
        Self {
            slots: UnsafeCell::new(slots),
            next: AtomicUsize::new(0),
        }
    }

    /// Hands out the next slot.
    fn alloc(&self) -> Option<*mut T> {
        let idx = self
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < N).then_some(n + 1)
            })
            .ok()?;
        // SAFETY: `idx < N`.
        Some(unsafe { self.slots.get().cast::<T>().add(idx) })
    }

    /// Hands out every remaining slot as `(first, count)`.
    fn take_rest(&self) -> (*mut T, usize) {
        let used = self.next.swap(N, Ordering::Relaxed);
        // SAFETY: `used <= N`, so the pointer is in bounds or one past the end.
        (unsafe { self.slots.get().cast::<T>().add(used) }, N - used)
    }
}

static PT_POOL: PagePool<TranslationTable, PT_POOL_COUNT> =
    PagePool::new([const { TranslationTable::empty() }; PT_POOL_COUNT]);

static USER_BACKING: PagePool<[u8; PAGE_SIZE], USER_PAGE_POOL_PAGES> =
    PagePool::new([[0; PAGE_SIZE]; USER_PAGE_POOL_PAGES]);

#[derive(Default)]
struct StaticPtAlloc;

impl PageTableAllocator for StaticPtAlloc {
    fn alloc_table(&mut self) -> Option<*mut TranslationTable> {
        let table = PT_POOL.alloc()?;
        // SAFETY: The pool hands out each aligned table once.
        unsafe { (*table).zero() };
        Some(table)
    }
}

fn alloc_user_backing_page() -> Option<usize> {
    USER_BACKING.alloc().map(|page| page as usize)
}

pub(super) fn run_el0_init_smoke(elf_bytes: &[u8], gic: Option<rusnux_arch::Gic>) -> bool {
    let mut alloc = StaticPtAlloc;
    let Some(root_ptr) = alloc.alloc_table() else {
        log_warn!("el0", "failed to allocate root page table");
        return false;
    };
    let root_pa = root_ptr as usize;
    if kernel_root_pt() == 0 {
        set_kernel_root_pt(root_pa);
    }
    set_current_root_pt(root_pa);

    // SAFETY: `root_ptr` is a freshly zeroed, 4 KiB-aligned table from `PT_POOL`
    // and exclusively owned by `pt` for the duration of this block.
    let mut pt = unsafe { PageTableBuilder::new(root_ptr, VaBits::Bits39, &mut alloc) };

    let mut mmio_ok = true;
    platform::for_each_mmio(|base, size| {
        if mmio_ok && pt.identity_map_mmio(base, size).is_err() {
            mmio_ok = false;
        }
    });
    if !mmio_ok {
        log_warn!("el0", "MMIO identity map failed");
        return false;
    }
    let Some((base, size)) = platform::info().ram_window else {
        log_warn!("el0", "RAM window unavailable");
        return false;
    };
    let (text, rodata) = (sections::text(), sections::rodata());
    if rusnux_arch::map_ram_wx(&mut pt, base, size, Some(text), &[rodata]).is_err() {
        log_warn!("el0", "RAM identity map failed");
        return false;
    }

    // Load static EL0 ELF64 into fresh physical backing frames mapped at 0x0040_0000+.
    // SAFETY: `alloc_user_backing_page` returns unique, writable, 4 KiB-aligned pages from
    // `USER_BACKING`, which are directly reachable pre-MMU during early boot.
    let loaded = match unsafe {
        runtime::load_elf_user_image_with_backing(
            elf_bytes,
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

    let mmu_ok = if mmu::is_mmu_enabled() {
        // SAFETY: `root_pa` is a valid, 4 KiB-aligned page table identity-mapping all active kernel code/data/MMIO.
        unsafe { usermode::set_user_ttbr0(root_pa as u64, 0) };
        barrier::dsb_ish();
        cacheflush::icache_inv_all();
        true
    } else {
        // SAFETY: `root_pa` identity-maps all active kernel code, stack, heap, DTB, and MMIO.
        unsafe { mmu::enable_kernel_mmu(root_pa) }
    };
    if !mmu_ok {
        log_warn!("el0", "MMU enable failed (CurrentEL != 1)");
        return false;
    }
    log_info!(
        "mmu",
        "EL1 MMU ENABLED (SCTLR_EL1=0x{:x} TTBR0=0x{:x} entry=0x{:x} sp=0x{:x})",
        mmu::paging_status(),
        root_pa,
        loaded.entry,
        loaded.stack_top
    );

    if let Err(e) = ptdump::check_wx() {
        log_warn!("el0", "{}", e);
        return false;
    }

    if let Some(gic) = gic {
        let Some(ppis) = platform::timer_ppis() else {
            log_warn!("recovery", "missing timer PPIs");
            return false;
        };
        // SAFETY: The active tables cover the static backing pool and RUNTIME is installed.
        let result = unsafe { crate::process::probe(&mut pt, alloc_user_backing_page, gic, ppis) };
        if let Err(e) = result {
            log_warn!("recovery", "{}", e);
            return false;
        }
    }

    // Reserve remaining backing pool for EL0 brk()/mmap() syscalls.
    let (pool_start, pool_pages) = USER_BACKING.take_rest();
    let (pool_base, pool_size) = (pool_start as usize, pool_pages * PAGE_SIZE);

    {
        let mut guard = RUNTIME.lock();
        if let Some(ref mut rt) = *guard {
            let mmap_base = loaded.brk_base.saturating_add(0x10_0000);
            rt.set_map_page_cb(|va, pa, flags| {
                map_user_page_cb::<StaticPtAlloc>(va, pa, flags).map_err(|_| ())
            });
            // SAFETY: `[pool_base, pool_base + pool_size)` is the `'static`, 4 KiB-aligned,
            // identity-mapped tail of `USER_BACKING` detached by `take_rest`, so it is
            // writable, directly addressable, and unaliased.
            unsafe { rt.set_user_page_pool(pool_base, pool_size) };
            rt.reset_for_process(loaded.brk_base, mmap_base);
            rt.unwind_on_exit = true;
        }
    }

    log_info!("el0", "dropping to EL0t -> initramfs EL0 probe...");
    // SAFETY: Running at EL1 with MMU enabled, `RUNTIME` initialized with `unwind_on_exit`,
    // and valid user-accessible ELF code and stack mapped at `loaded.entry` / `loaded.stack_top`.
    let exit_code = unsafe { usermode::enter_user_mode(loaded.entry, loaded.stack_top, 0) };
    let _ = switch_to_kernel_root();
    if exit_code == 0 {
        log_info!("el0", "PASS init-smoke exited with code 0");
        true
    } else {
        log_warn!("el0", "FAIL init-smoke exited with code 0x{:x}", exit_code);
        false
    }
}
