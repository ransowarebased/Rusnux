//! Set up the first dynamic userspace process, run it and release its read-only backend.

use alloc::boxed::Box;
use rusnux_arch::mmu::{PageFlags, PageTableBuilder, TranslationTable, VaBits, PAGE_SIZE};
use rusnux_arch::{barrier, cacheflush, timer, tlbflush};
use rusnux_fs::{BlockDevice, GptEntry};
use rusnux_kernel_core::log_info;
use rusnux_kernel_core::mm::{heap::GLOBAL_HEAP, pmm::PMM};
use rusnux_kernel_core::runtime::{
    load_dynamic_elf_user_image_with_backing, DynamicLoadPlan, Ext4RoBackend,
};

use crate::memory::BootMemory;
use crate::paging::{alloc_user_page_from_pmm, PmmPtAlloc, Tables};
use crate::{elf_files, platform, process, RUNTIME};

// Keep the initial user layout above the low identity mappings.
const EXE_LOAD_BIAS: u64 = 0x0010_0000_0000;
const INTERP_LOAD_BIAS: u64 = 0x0010_2000_0000;
const INIT_STACK_TOP: u64 = 0x0010_7FFF_F000;
/// Number of 4 KiB pages mapped for the initial EL0 stack (64 KiB).
const INIT_STACK_PAGES: usize = 16;
/// Size of fallback user page pool handed to `RUNTIME` for `brk`/`mmap` (4 MiB).
const USER_MMAP_POOL_PAGES: usize = 1024;

// The supervised block-device runner uses the boot root. Keep all runtime
// mapping changes in its high EL0 window, above kernel identity mappings.
fn update_page<T>(
    va: usize,
    change: impl FnOnce(&mut PageTableBuilder<'_, PmmPtAlloc>) -> Result<T, ()>,
) -> Result<T, ()> {
    if !(EXE_LOAD_BIAS..INIT_STACK_TOP).contains(&(va as u64)) {
        return Err(());
    }
    let root = rusnux_kernel_core::ROOT_PT_PA.load(core::sync::atomic::Ordering::Acquire);
    if root == 0 {
        return Err(());
    }
    let mut alloc = PmmPtAlloc;
    // SAFETY: The runtime lock serializes SVC updates to the live boot root.
    let mut pt =
        unsafe { PageTableBuilder::new(root as *mut TranslationTable, VaBits::Bits39, &mut alloc) };
    let result = change(&mut pt)?;
    barrier::dsb_ish();
    tlbflush::tlb_flush_page(va);
    Ok(result)
}

fn map_page(va: usize, pa: usize, flags: PageFlags) -> Result<(), ()> {
    update_page(va, |pt| pt.map_user_page(va, pa, flags).map_err(|_| ()))
}

fn protect_page(va: usize, flags: PageFlags) -> Result<bool, ()> {
    let changed = update_page(va, |pt| pt.protect_user_page(va, flags).map_err(|_| ()))?;
    if changed && flags.executable {
        cacheflush::icache_inv_all();
    }
    Ok(changed)
}

fn unmap_page(va: usize) -> Result<Option<usize>, ()> {
    update_page(va, |pt| pt.unmap_user_page(va).map_err(|_| ()))
}

pub(super) fn probe_recovery(memory: &BootMemory) -> Result<(), &'static str> {
    let ppis = platform::timer_ppis().ok_or("missing or invalid timer PPIs")?;
    let gic = platform::irq_controller().ok_or("missing interrupt controller")?;
    let tables = Tables::prepare(memory)?;
    tables.activate("")?;
    let mut alloc = PmmPtAlloc;
    // SAFETY: The live root is exclusively managed by the boot CPU.
    let mut pt = unsafe {
        PageTableBuilder::new(
            tables.root_pa as *mut TranslationTable,
            VaBits::Bits39,
            &mut alloc,
        )
    };
    // SAFETY: Fresh PMM frames in the identity window, active root and initialized runtime.
    unsafe { process::probe(&mut pt, alloc_user_page_from_pmm, gic, ppis) }
}

pub(super) fn run_init_process<D: BlockDevice + Send + 'static>(
    mut disk: D,
    root: GptEntry,
    memory: &BootMemory,
    candidates: &[&str],
    envp: &[&str],
) -> Result<(), &'static str> {
    let t_read_start = timer::uptime_ms();
    let files = elf_files::read_init(&mut disk, &root, candidates, || {
        // read_init calls back only after successfully reading another chunk.
        crate::watchdog::progress();
        platform::poll_io();
    })?;
    let read_ms = timer::uptime_ms().saturating_sub(t_read_start);
    let hs = GLOBAL_HEAP.stats();
    log_info!(
        "heap",
        "used={}K free={}K init={}B interp={}B read={}ms",
        hs.used_bytes / 1024,
        hs.free_bytes / 1024,
        files.executable.len(),
        files.interpreter.len(),
        read_ms
    );

    let tables = Tables::prepare(memory)?;
    let root_pa = tables.root_pa;
    let mut alloc = PmmPtAlloc;
    // SAFETY: Tables::prepare provides the boot CPU's exclusive L1 root before EL0 entry.
    let mut pt = unsafe {
        PageTableBuilder::new(root_pa as *mut TranslationTable, VaBits::Bits39, &mut alloc)
    };
    let mut random = [0u8; 16];
    rusnux_kernel_core::rng::fill_random(&mut random);
    let plan = DynamicLoadPlan {
        exe_bytes: files.executable,
        exe_load_bias: EXE_LOAD_BIAS,
        interp_bytes: Some(files.interpreter),
        interp_load_bias: INTERP_LOAD_BIAS,
        stack_top: INIT_STACK_TOP,
        stack_pages: INIT_STACK_PAGES,
        argv: &[files.path],
        envp,
        execfn: files.path,
        exe_path: files.path,
        effective_ids: (0, 0),
        random,
        uid: 0,
        gid: 0,
    };
    let t_load_start = timer::uptime_ms();
    // SAFETY: PMM provides unique writable backing frames and the boot CPU owns the tables.
    let loaded = unsafe {
        load_dynamic_elf_user_image_with_backing(&plan, &mut pt, alloc_user_page_from_pmm)
    }?;
    crate::watchdog::progress();
    let load_ms = timer::uptime_ms().saturating_sub(t_load_start);

    // Reserve a contiguous 4 MiB PMM user pool for EL0 brk/mmap syscalls.
    let pool_pa = PMM
        .lock()
        .alloc_contiguous(USER_MMAP_POOL_PAGES)
        .unwrap_or(0) as usize;
    let pool_size = if pool_pa != 0 {
        USER_MMAP_POOL_PAGES * PAGE_SIZE
    } else {
        0
    };

    tables.activate("")?;
    log_info!(
        "el0-init",
        "enter {} e=0x{:x} exe_e=0x{:x} sp=0x{:x} pgs={} brk=0x{:x} load={}ms",
        files.interp_path,
        loaded.image.entry,
        loaded.exe_entry,
        loaded.image.stack_top,
        loaded.mapped_pages,
        loaded.image.brk_base,
        load_ms
    );

    // Never enter EL0 holding RUNTIME. The SVC handler acquires the same lock.
    {
        let mut guard = RUNTIME.lock();
        let rt = guard.as_mut().ok_or("syscall runtime unavailable")?;
        let ro_fs = Ext4RoBackend::new(disk, root.first_lba);
        rt.attach_ro_fs(Box::new(ro_fs));
        rt.set_exec_path(files.path);
        rt.set_map_page_cb(map_page);
        rt.set_protect_page_cb(protect_page);
        rt.set_unmap_page_cb(unmap_page);
        if pool_size > 0 {
            // SAFETY: `[pool_pa, pool_pa + pool_size)` is a unique, 4 KiB-aligned
            // contiguous PMM allocation inside our NormalWb identity-mapped window.
            unsafe { rt.set_user_page_pool(pool_pa, pool_size) };
        }
        let mmap_base = loaded.image.brk_base.saturating_add(0x0100_0000);
        rt.reset_for_process(loaded.image.brk_base, mmap_base);
        {
            let mut mm = rt.mm.lock();
            mm.vmm = loaded.mappings.clone();
            mm.vmm.va_limit = INIT_STACK_TOP;
        }
        rusnux_kernel_core::vfs::procfs::publish_process(
            rt.pid, rt.ppid, plan.argv, files.path, &loaded,
        );
        rt.unwind_on_exit = true;
        rt.reset_trace();
        rt.set_trace_enabled(true);
    }
    // SAFETY: The image and stack are mapped and the runtime lock has been released.
    let (rc, reason, cpacr) = unsafe {
        process::run(
            process::UserLaunchInfo {
                entry: loaded.image.entry,
                stack_top: loaded.image.stack_top,
                interp_base: loaded.interp_base,
                exe_load_bias: loaded.exe_load_bias,
            },
            root_pa,
        )
    };
    finish(rc, reason, cpacr);
    if reason != crate::watchdog::ABORT_NONE {
        return Err(crate::watchdog::abort_reason_str(reason));
    }
    if rc != 0 {
        return Err("init returned nonzero status");
    }
    Ok(())
}

const MAX_LOGGED_TRACE_LINES: usize = 28;

fn finish(rc: i32, abort_reason: u8, cpacr_el1: u64) {
    use crate::watchdog;
    {
        let mut guard = RUNTIME.lock();
        if let Some(ref mut rt) = *guard {
            rt.set_trace_enabled(false);
            let sum = rt.trace_summary();
            log_info!(
                "el0-init",
                "exit rc={} why={} sc={} unh={} f_unh={:?} h={} t={} ticks={} cpacr=0x{:x}",
                rc,
                watchdog::abort_reason_str(abort_reason),
                sum.total_syscalls,
                sum.unhandled_count,
                sum.first_unhandled_nr,
                sum.head_len,
                sum.tail_len,
                rusnux_arch::irq::irq_tick_count(),
                cpacr_el1
            );
            let entries = rt.trace_entries();
            for (i, e) in entries.iter().take(MAX_LOGGED_TRACE_LINES).enumerate() {
                crate::watchdog::progress();
                log_info!(
                    "sc",
                    "[{}] nr={} a0=0x{:x} a1=0x{:x} r={}",
                    i,
                    e.nr,
                    e.arg0,
                    e.arg1,
                    e.ret
                );
            }
            rusnux_kernel_core::vfs::procfs::remove_process(rt.pid);
            let _ = rt.take_ro_fs();
        }
    }
}
