//! Set up the first dynamic userspace process, run it and release its read-only backend.

use alloc::boxed::Box;
use rusnux_arch_aarch64::mmu::{PageTableBuilder, TranslationTable, VaBits, PAGE_SIZE};
use rusnux_fs::{BlockDevice, GptEntry};
use rusnux_kernel_core::log_info;
use rusnux_kernel_core::mm::{heap::GLOBAL_HEAP, pmm::PMM};
use rusnux_kernel_core::runtime::{
    load_dynamic_elf_user_image_with_backing, DynamicLoadPlan, Ext4RoBackend,
};

use crate::memory::{map_user_page_cb, BootMemory};
use crate::paging::{alloc_user_page_from_pmm, PmmPtAlloc, Tables};
use crate::{board, elf_files, process, RUNTIME};

// Keep the initial user layout above the low identity mappings.
const EXE_LOAD_BIAS: u64 = 0x0010_0000_0000;
const INTERP_LOAD_BIAS: u64 = 0x0010_2000_0000;
const INIT_STACK_TOP: u64 = 0x0010_7FFF_F000;
/// Number of 4 KiB pages mapped for the initial EL0 stack (64 KiB).
const INIT_STACK_PAGES: usize = 16;
/// Size of fallback user page pool handed to `RUNTIME` for `brk`/`mmap` (4 MiB).
const USER_MMAP_POOL_PAGES: usize = 1024;

pub(super) fn run_init_process<D: BlockDevice + Send + 'static>(
    mut disk: D,
    root: GptEntry,
    memory: &BootMemory,
    candidates: &'static [&'static str],
    envp: &[&str],
) -> Result<(), &'static str> {
    let files = elf_files::read_init(&mut disk, &root, candidates, board::boot::poll)?;
    let hs = GLOBAL_HEAP.stats();
    log_info!(
        "heap",
        "used={}K free={}K init={}B interp={}B",
        hs.used_bytes / 1024,
        hs.free_bytes / 1024,
        files.executable.len(),
        files.interpreter.len()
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
        random,
        uid: 0,
        gid: 0,
    };
    // SAFETY: PMM provides unique writable backing frames and the boot CPU owns the tables.
    let loaded = unsafe {
        load_dynamic_elf_user_image_with_backing(&plan, &mut pt, alloc_user_page_from_pmm)
    }?;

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
        "enter {} e=0x{:x} exe_e=0x{:x} sp=0x{:x} pgs={} brk=0x{:x}",
        files.interp_path,
        loaded.image.entry,
        loaded.exe_entry,
        loaded.image.stack_top,
        loaded.mapped_pages,
        loaded.image.brk_base
    );

    // Never enter EL0 holding RUNTIME. The SVC handler acquires the same lock.
    {
        let mut guard = RUNTIME.lock();
        let rt = guard.as_mut().ok_or("syscall runtime unavailable")?;
        let ro_fs = Ext4RoBackend::new(disk, root.first_lba);
        rt.attach_ro_fs(Box::new(ro_fs));
        rt.set_exec_path(files.path);
        rt.set_map_page_cb(map_user_page_cb::<PmmPtAlloc>);
        if pool_size > 0 {
            // SAFETY: `[pool_pa, pool_pa + pool_size)` is a unique, 4 KiB-aligned
            // contiguous PMM allocation inside our NormalWb identity-mapped window.
            unsafe { rt.set_user_page_pool(pool_pa, pool_size) };
        }
        let mmap_base = loaded.image.brk_base.saturating_add(0x0100_0000);
        rt.reset_for_process(loaded.image.brk_base, mmap_base);
        rt.unwind_on_exit = true;
        rt.reset_trace();
        rt.trace_enabled = true;
    }
    // SAFETY: The image and stack are mapped and the runtime lock has been released.
    let (rc, reason, cpacr) = unsafe { process::run(&loaded, root_pa) };
    finish(rc, reason, cpacr);
    Ok(())
}

const MAX_LOGGED_TRACE_LINES: usize = 28;

fn finish(rc: i32, abort_reason: u8, cpacr_el1: u64) {
    use crate::watchdog;
    {
        let mut guard = RUNTIME.lock();
        if let Some(ref mut rt) = *guard {
            rt.trace_enabled = false;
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
                watchdog::irq_tick_count(),
                cpacr_el1
            );
            let entries = rt.trace_entries();
            for (i, e) in entries.iter().take(MAX_LOGGED_TRACE_LINES).enumerate() {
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
            let _ = rt.take_ro_fs();
        }
    }
}
