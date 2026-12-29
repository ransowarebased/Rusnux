#![no_std]
#![no_main]

//! `rusnux` — Generic ARM64 Rust (`no_std`) kernel binary.
//!
//! Zero Linux code dependency. Supports:
//! - `--features board-qemu-virt` (default, smoke-tested in QEMU `virt` with live MMU + EL0 init-smoke)
//! - `--features board-sm6125-ginkgo` (Redmi Note 8 / Qualcomm SM6125 / `trinket`)

use core::panic::PanicInfo;

use rusnux_arch_aarch64::exceptions;
#[cfg(feature = "board-sm6125-ginkgo")]
use rusnux_arch_aarch64::smp::{bring_up_secondaries, set_secondary_vbar};
use rusnux_arch_aarch64::sysregs::{self, MidrInfo};
use rusnux_arch_aarch64::{boot::park_cpu, timer, BootInfo, IrqSafeSpinLock};
use rusnux_kernel_core::fdt::{Fdt, MemRange, ReservedMemRange};
use rusnux_kernel_core::log::{self, LogLevel};
use rusnux_kernel_core::mm::{heap::GLOBAL_HEAP, pmm::PMM};
use rusnux_kernel_core::runtime::{self, KernelSyscallRuntime};
use rusnux_kernel_core::selftest;
use rusnux_kernel_core::{kprintln, log_info, log_warn};

#[cfg(feature = "board-qemu-virt")]
use rusnux_board_qemu_virt as board;

#[cfg(feature = "board-sm6125-ginkgo")]
use rusnux_board_sm6125_ginkgo as board;

extern "C" {
    static __image_start: u8;
    static __image_end: u8;
    static __heap_start: u8;
    static __heap_end: u8;
}

#[cfg(feature = "board-sm6125-ginkgo")]
mod ginkgo;
#[cfg(feature = "board-qemu-virt")]
mod qemu;
mod selftests;
mod traps;

// ===========================================================================
// Global syscall runtime (wired to EL0 SVC #0 vector)
// ===========================================================================

static RUNTIME: IrqSafeSpinLock<Option<KernelSyscallRuntime>> = IrqSafeSpinLock::new(None);

fn wait_ms_polling_usb(ms: u64) {
    #[cfg(feature = "board-sm6125-ginkgo")]
    {
        let freq = timer::frequency_hz();
        if freq == 0 {
            for _ in 0..ms.saturating_mul(10) {
                board::poll_usb_console();
                if board::read_buttons().any_pressed() {
                    kprintln!("[BTN] emergency reset requested");
                    board::emergency_reset();
                }
            }
            return;
        }
        let target = timer::us_to_ticks(ms.saturating_mul(1_000));
        let start = timer::ticks();
        while timer::ticks().wrapping_sub(start) < target {
            board::poll_usb_console();
            if board::read_buttons().any_pressed() {
                kprintln!("[BTN] emergency reset requested");
                board::emergency_reset();
            }
            timer::delay_us(100);
        }
        board::poll_usb_console();
    }
    #[cfg(not(feature = "board-sm6125-ginkgo"))]
    {
        timer::delay_ms(ms);
    }
}

fn init_early_heap() {
    let heap_start = core::ptr::addr_of!(__heap_start) as usize;
    let heap_end = core::ptr::addr_of!(__heap_end) as usize;
    let heap_size = heap_end.saturating_sub(heap_start);
    // SAFETY: `__heap_start..__heap_end` is reserved exclusively for the early kernel heap
    // by the linker script, and `init_early_heap` is called once on the boot CPU before
    // any heap allocations occur.
    unsafe {
        GLOBAL_HEAP.init(heap_start as *mut u8, heap_size);
    }
}

fn init_pmm(boot: &BootInfo) -> (u64, u64) {
    let mut pmm = PMM.lock();
    let mut added_ram = false;

    if boot.dtb_ptr != 0 {
        // SAFETY: The bootloader/firmware passes either 0 or a valid, readable FDT blob
        // in `boot.dtb_ptr` that remains mapped for early boot initialization.
        if let Ok(fdt) = unsafe { Fdt::from_raw(boot.dtb_ptr as *const u8) } {
            let mut mem_buf = [MemRange::default(); 8];
            let mem_count = fdt.memory_regions(&mut mem_buf);
            for r in &mem_buf[..mem_count] {
                if r.size > 0 {
                    pmm.add_ram_region(r.base, r.size);
                    added_ram = true;
                }
            }
            let mut rsv_buf = [ReservedMemRange::default(); 32];
            let rsv_count = fdt.reserved_memory_regions(&mut rsv_buf);
            for r in &rsv_buf[..rsv_count] {
                if r.size > 0 {
                    pmm.reserve_region(r.base, r.size);
                }
            }
        }
    }

    if !added_ram {
        for &(base, size) in board::ram_regions() {
            pmm.add_ram_region(base as u64, size as u64);
        }
    }

    let img_start = core::ptr::addr_of!(__image_start) as u64;
    let img_end = core::ptr::addr_of!(__image_end) as u64;
    pmm.reserve_region(img_start, img_end.saturating_sub(img_start));

    #[cfg(feature = "board-sm6125-ginkgo")]
    for r in board::reserved_regions() {
        pmm.reserve_region(r.base as u64, r.size as u64);
    }

    let stats = pmm.stats();
    (stats.total_ram_bytes, stats.reserved_bytes)
}

/// Primary Rust entry point invoked from the ARM64 boot stub in EL1.
///
/// Initializes trap vectors, early heap, console, FDT/PMM, GIC, VFS syscall runtime,
/// self-tests, optional SMP/eMMC bring-up, and finally powers off, resets, or parks in WFI.
#[no_mangle]
pub extern "Rust" fn kernel_entry(boot: BootInfo) -> ! {
    exceptions::register_sync_handler(traps::on_sync_exception);
    exceptions::register_irq_handler(traps::on_irq);
    exceptions::register_serror_handler(traps::on_serror_exception);
    exceptions::register_svc_handler(traps::on_svc);

    init_early_heap();
    board::init_console();
    log::set_level(LogLevel::Info);

    let midr = MidrInfo::decode(boot.midr);
    kprintln!("================================================================");
    kprintln!("  Rusnux v0.1.0 (ARM64 no_std, zero-Linux Rust kernel)");
    kprintln!("  Board: {} | Multi-OEM DT-driven architecture", board::BOARD_NAME);
    kprintln!("================================================================");

    log_info!(
        "boot",
        "entry_el=EL{} mpidr=0x{:x} midr=0x{:08x} (impl=0x{:02x} part=0x{:03x}) dtb=0x{:x}",
        boot.entry_el,
        boot.mpidr,
        boot.midr,
        midr.implementer,
        midr.part_num,
        boot.dtb_ptr
    );
    log_info!(
        "timer",
        "CNTFRQ_EL0={} Hz uptime={} us",
        timer::frequency_hz(),
        timer::uptime_us()
    );

    let mut psci_buf = [0u8; 8];
    let mut psci_len = 0usize;
    if boot.dtb_ptr != 0 {
        // SAFETY: The bootloader/firmware passes either 0 or a valid, readable FDT blob
        // in `boot.dtb_ptr` that remains mapped for early boot initialization.
        if let Ok(fdt) = unsafe { Fdt::from_raw(boot.dtb_ptr as *const u8) } {
            rusnux_kernel_core::rng::seed_global_rng_from_fdt(&fdt);
            if let Some(m) = fdt.psci_method() {
                let n = m.len().min(psci_buf.len());
                psci_buf[..n].copy_from_slice(&m.as_bytes()[..n]);
                psci_len = n;
            }
            if let Some(args) = fdt.chosen_bootargs() {
                log_info!("fdt", "chosen/bootargs: {}", args);
            }
        }
    }
    let psci_method = if psci_len > 0 {
        core::str::from_utf8(&psci_buf[..psci_len]).ok()
    } else {
        None
    };

    let psci = board::psci_client(psci_method);
    let (psci_maj, psci_min) = psci.version();
    log_info!(
        "psci",
        "conduit={:?} version={}.{}",
        psci.conduit(),
        psci_maj,
        psci_min
    );

    let img_start = core::ptr::addr_of!(__image_start) as usize;
    let img_end = core::ptr::addr_of!(__image_end) as usize;
    let (total_ram, reserved_bytes) = init_pmm(&boot);
    let heap_stats = GLOBAL_HEAP.stats();
    log_info!(
        "mm",
        "image=0x{:x}..0x{:x} ({} KiB) ram={} MiB reserved={} KiB heap={} KiB",
        img_start,
        img_end,
        img_end.saturating_sub(img_start) / 1024,
        total_ram / (1024 * 1024),
        reserved_bytes / 1024,
        heap_stats.total_bytes / 1024
    );

    let _gic = board::init_irq();
    #[cfg(feature = "board-sm6125-ginkgo")]
    {
        use rusnux_arch_aarch64::gic::InterruptController;
        let (pon_apid, vol_up_apid) = board::init_button_poll();
        log_info!("btn", "pon_apid={:?} vol_up_apid={:?}", pon_apid, vol_up_apid);
        _gic.set_priority(timer::VIRTUAL_TIMER_PPI, 0x80);
        _gic.enable_irq(timer::VIRTUAL_TIMER_PPI);
        traps::arm_hard_reset_watchdog(35);
    }
    log_info!("irq", "GIC initialized (SCTLR_EL1=0x{:x})", sysregs::read_sctlr_el1());

    // Initialize VFS mounts and global syscall runtime before smoke tests / EL0.
    {
        let mut rt = KernelSyscallRuntime::new();
        rt.attach_vfs(runtime::init_vfs_mounts());
        *RUNTIME.lock() = Some(rt);
    }

    let dtb_opt = if boot.dtb_ptr != 0 {
        Some(boot.dtb_ptr)
    } else {
        None
    };
    let summary = selftest::run_selftests(dtb_opt);
    for r in &summary.results {
        if r.passed {
            log_info!("selftest", "PASS {:<8} - {}", r.name, r.detail);
        } else {
            log_warn!("selftest", "FAIL {:<8} - {}", r.name, r.detail);
        }
    }

    selftests::run_driver_smoke_checks();

    #[cfg(feature = "board-sm6125-ginkgo")]
    {
        set_secondary_vbar(sysregs::read_vbar_el1());
        let smp = bring_up_secondaries(&psci, boot.mpidr, board::cpu_mpidrs(), 20_000, timer::delay_us);
        log_info!(
            "smp",
            "attempted={} online={}/{} mask=0x{:x} errs={}",
            smp.attempted,
            smp.online_count,
            board::cpu_mpidrs().len(),
            smp.online_mask,
            smp.errors
        );
        ginkgo::probe_emmc_readonly(boot.dtb_ptr);
    }

    #[cfg(feature = "board-qemu-virt")]
    let el0_ok = qemu::run_el0_init_smoke();
    #[cfg(not(feature = "board-qemu-virt"))]
    let el0_ok = true;

    if summary.all_passed() && el0_ok {
        kprintln!("[SELFTEST] ALL PASSED ({}/{})", summary.passed, summary.total);
    } else {
        kprintln!(
            "[SELFTEST] FAILED ({} failed / {} total, el0_ok={})",
            summary.failed,
            summary.total,
            el0_ok
        );
    }

    if board::AUTO_POWEROFF_AFTER_SELFTEST {
        log_info!("power", "requesting PSCI SYSTEM_OFF");
        psci.system_off();
    }

    if let Some(secs) = board::auto_reset_seconds() {
        log_info!("power", "auto-reset armed: rebooting back to stock MIUI in {}s", secs);
        for rem in (1..=secs).rev() {
            kprintln!("[AUTO-RESET] rebooting in {}s (eMMC untouched)...", rem);
            wait_ms_polling_usb(1000);
        }
        board::flush_persistent_logs();
        log_info!("power", "requesting PSCI SYSTEM_RESET now");
        board::emergency_reset();
    }

    log_info!("idle", "entering low-power WFI loop");
    loop {
        sysregs::wfi();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    kprintln!("[PANIC] {}", info);
    board::flush_persistent_logs();
    if board::AUTO_RESET_AFTER_SECONDS.is_some() {
        wait_ms_polling_usb(2000);
        board::emergency_reset();
    }
    park_cpu();
}
