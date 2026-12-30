#![no_std]
#![no_main]

//! `rusnux` — ARM64 kernel image of Rusnux. The x86-64 image is `arch/x86`.
//!
//! One relocatable Image binds the BSP using the bootloader FDT.

extern crate alloc;
use core::panic::PanicInfo;

use rusnux_arch::exceptions;
use rusnux_arch::{cputype::MidrInfo, mmu, power};
use rusnux_arch::{boot::park_cpu, timer, BootInfo};
use rusnux_kernel_core::fdt::Fdt;
use rusnux_kernel_core::log::{self, LogLevel};
use rusnux_kernel_core::mm::heap::GLOBAL_HEAP;
use rusnux_kernel_core::runtime::RUNTIME;
use rusnux_linux_compat::errno::Errno;
#[cfg(feature = "selftests")]
use rusnux_kernel_selftests::kernel as selftest;
use rusnux_kernel_core::{kprintln, log_info, log_warn};

use rusnux_arch::{irq, paging, process, psci_ctl as psci, traps};
use rusnux_kernel_core::{platform_ops, reboot, tick, watchdog};
use rusnux_platform as platform;
use rusnux_kernel_selftests::watchdog as watchdog_tests;

mod memory {
    pub(crate) use rusnux_arch::memory::*;
    pub(crate) use rusnux_kernel_core::ROOT_PT_PA;
}

const _: () = assert!(
    memory::MAX_RAM_REGIONS == rusnux_kernel_core::mm::pmm::MAX_RAM_REGIONS
        && memory::MAX_RESERVED_REGIONS == rusnux_kernel_core::mm::pmm::MAX_RESERVED_REGIONS
);

fn log_info_hook(tag: &'static str, args: core::fmt::Arguments<'_>) {
    log::log_fmt(LogLevel::Info, tag, args);
}

fn log_warn_hook(tag: &'static str, args: core::fmt::Arguments<'_>) {
    log::log_fmt(LogLevel::Warn, tag, args);
}

fn trap_print_hook(args: core::fmt::Arguments<'_>) {
    kprintln!("{}", args);
}

fn alloc_frame_hook() -> Option<u64> {
    rusnux_kernel_core::mm::pmm::PMM.lock().alloc_frame()
}

fn take_exit_status_hook() -> Option<i32> {
    RUNTIME
        .lock()
        .as_mut()
        .and_then(|rt| rt.exit_status.take())
}

static TIMEOUT_FRAME_HOOKS: watchdog::TimeoutFrameHooks = watchdog::TimeoutFrameHooks {
    save: process::save_timeout_frame,
    clear: process::clear_timeout_frame,
};

fn install_timeout_frame_hooks() {
    watchdog::register_timeout_frame_hooks(&TIMEOUT_FRAME_HOOKS);
}

fn for_each_mmio_hook(f: &mut dyn FnMut(usize, usize)) {
    platform_ops::for_each_mmio(f);
}

fn for_each_nc_hook(f: &mut dyn FnMut(usize, usize)) {
    platform_ops::for_each_non_cacheable(f);
}

fn dispatch_svc_hook(frame: &mut rusnux_arch::TrapFrame, sole_owner: bool) -> isize {
    let nr = frame.svc_nr();
    let args = frame.svc_args();
    // When the boot CPU is the sole runtime owner, a contended lock here
    // would spin forever with IRQs masked inside the SVC.
    let mut guard = if sole_owner {
        RUNTIME.try_lock().expect("recursive SVC runtime lock")
    } else {
        RUNTIME.lock()
    };
    let Some(ref mut rt) = *guard else {
        return Errno::ENOSYS.as_isize();
    };
    // Defer the assembly unwind until both spinlocks have been released.
    let unwind = rt.unwind_on_exit;
    rt.unwind_on_exit = false;
    let r = match rusnux_kernel_core::el0_syscall(frame, rt) {
        Some(ret) => ret,
        None => {
            let dispatched = rusnux_linux_compat::dispatch::dispatch_syscall(rt, nr, args);
            frame.set_return_val(dispatched);
            dispatched
        }
    };
    rt.unwind_on_exit = unwind;
    if let Some(status) = rt.exit_status {
        drop(guard);
        // SAFETY: The active EL0 process requested exit and all runtime locks are released.
        unsafe { rusnux_arch::usermode::exit_user_mode(status) };
    }
    if rt.trace_enabled() {
        rt.record_syscall_trace(nr, args, r);
    }
    drop(guard);
    r
}

static PAGING_HOOKS: paging::PagingHooks = paging::PagingHooks {
    alloc_frame: alloc_frame_hook,
    log_info: log_info_hook,
    log_warn: log_warn_hook,
    notify_mmu_enabled: platform_ops::notify_mmu_enabled,
    for_each_mmio: for_each_mmio_hook,
    for_each_non_cacheable: for_each_nc_hook,
};

static PROCESS_HOOKS: process::ProcessHooks = process::ProcessHooks {
    install_timeout_frame_hooks,
    install_irq_hooks: watchdog::install_irq_hooks,
    has_button_observer: || platform_ops::info().has_button_observer,
    probe_el0_timeout: || platform_ops::info().probe_el0_timeout,
    guards_live: watchdog::guards_live,
    progress: watchdog::progress,
    begin_el0_watchdog: watchdog::begin_el0_watchdog,
    end_el0_watchdog: watchdog::end_el0_watchdog,
    take_exit_status: take_exit_status_hook,
    log_info: log_info_hook,
    log_warn: log_warn_hook,
    abort_none: watchdog::ABORT_NONE,
    abort_timer_timeout: watchdog::ABORT_TIMER_TIMEOUT,
    abort_timer_storm: watchdog::ABORT_TIMER_STORM,
    abort_guard_unavailable: watchdog::ABORT_GUARD_UNAVAILABLE,
};

static TRAP_HOOKS: traps::TrapHooks = traps::TrapHooks {
    sole_runtime_owner: || platform_ops::info().sole_runtime_owner,
    route_child_faults: || platform_ops::info().route_child_faults,
    poll_console: platform_ops::poll_console,
    sync_fault: watchdog::sync_fault,
    child_fault: rusnux_kernel_core::child_fault,
    before_syscall: watchdog::before_syscall,
    progress: watchdog::progress,
    print: trap_print_hook,
    dispatch_svc: dispatch_svc_hook,
};

extern "C" {
    static __heap_start: u8;
    static __heap_end: u8;
}

mod do_mounts;
mod elf_files;
mod exec;
mod init_smoke;
mod init_task;
mod initramfs;
#[cfg(feature = "selftests")]
mod selftests;

fn run_init_process(
    fs: initramfs::RamFs,
    args: &str,
    trace: bool,
    preempt_gic: Option<rusnux_arch::Gic>,
    timer_ppis: Option<(u32, u32)>,
) -> Result<i32, Errno> {
    let rdinit = boot_arg(args, "rdinit");
    let candidates: &[&str] = match rdinit.as_slice() {
        [] => &["/init", "/sbin/init", "/etc/init", "/bin/init", "/bin/sh"],
        explicit => explicit,
    };
    let (path, bytes) = candidates
        .iter()
        .find_map(|candidate| fs.executable(candidate).map(|b| (*candidate, b)))
        .ok_or(Errno::ENOENT)?;

    let ram = platform::info().ram_window.ok_or(Errno::ENOMEM)?;
    let mut mmio = alloc::vec::Vec::new();
    platform::for_each_mmio(|base, len| mmio.push((base, len)));
    extern "C" {
        static __text_start: u8;
        static __text_end: u8;
    }
    let text_start = core::ptr::addr_of!(__text_start) as usize;
    let text_end = core::ptr::addr_of!(__text_end) as usize;
    let text = text_end
        .checked_sub(text_start)
        .filter(|&len| len > 0)
        .map(|len| (text_start, len));
    // SAFETY: The boot CPU uses the same platform windows as early paging.
    let init = unsafe {
        rusnux_kernel_core::prepare_init(
            rusnux_kernel_core::UserLayout { ram, mmio, text },
            initramfs::mount(fs)?,
            bytes,
            &[path],
            &["PATH=/sbin:/bin", "HOME=/"],
        )?
    };
    let preempt_enabled = match (preempt_gic, timer_ppis) {
        (Some(gic), Some(ppis)) => {
            irq::init_preempt_route(gic, ppis)
                && tick::begin_el0_preempt(tick::DEFAULT_PREEMPT_TICK_MS)
        }
        _ => false,
    };

    let (entry, stack_top) = init.start(trace, preempt_enabled);
    log_info!(
        "init",
        "exec {} ({} bytes, EL0, preempt={})",
        path,
        bytes.len(),
        preempt_enabled
    );

    // SAFETY: The installed image owns the active page tables and initial stack.
    let rc = unsafe { process::enter_init(entry, stack_top, preempt_enabled) };
    if preempt_enabled {
        tick::end_el0_preempt();
    }
    rusnux_kernel_core::task::end_init();
    Ok(rc)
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

/// For repeated parameters the last value supplied by the bootloader wins.
fn boot_arg<'a>(args: &'a str, key: &str) -> Option<&'a str> {
    args.split_ascii_whitespace()
        .take_while(|arg| *arg != "--")
        .filter_map(|arg| arg.split_once('='))
        .filter_map(|(name, value)| (name == key).then_some(value))
        .last()
}

/// Run platform diagnostics even when partition discovery fails.
fn kernel_init(memory: &memory::BootMemory, label: &str, args: &str) -> bool {
    // SAFETY: Only the boot CPU probes the root controller, once after IRQ setup.
    let mut device = unsafe { platform::probe_root_device() };
    watchdog::progress();
    let root = device.as_mut().and_then(|disk| {
        match do_mounts::prepare_namespace(disk, label) {
            Ok(entry) => {
                platform::report_scan(disk);
                entry
            }
            Err(e) => {
                log_warn!("gpt", "scan failed: {:?}", e);
                platform::report_scan_failure(disk);
                None
            }
        }
    });
    watchdog::progress();
    // SAFETY: Platform probe windows remain accessible through the identity map.
    // No other CPU or IRQ handler is using these devices at this point.
    unsafe { platform::probe_platform() };
    watchdog::progress();
    if let Some(disk) = device {
        if let Some(root) = root {
            let init = boot_arg(args, "init");
            let candidates: &[&str] = match init.as_slice() {
                [] => &["/sbin/init", "/etc/init", "/bin/init", "/init", "/bin/sh"],
                explicit => explicit,
            };
            let path = boot_arg(args, "PATH").unwrap_or("/sbin:/bin");
            let env = alloc::format!("PATH={path}");
            return match exec::run_init_process(disk, root, memory, candidates, &[&env]) {
                Ok(()) => true,
                Err(e) => {
                    log_warn!("el0-init", "{}", e);
                    false
                }
            };
        } else {
            platform::report_storage(&disk);
        }
    }
    false
}

/// Primary Rust entry point invoked from the ARM64 boot stub in EL1.
///
/// Initializes trap vectors, early heap, console, FDT/PMM, GIC, VFS syscall runtime,
/// self-tests, optional SMP and block-device boot, and finally powers off, resets, or parks in WFI.
#[no_mangle]
pub extern "Rust" fn kernel_entry(boot: BootInfo) -> ! {
    memory::register_root_pt(&rusnux_kernel_core::ROOT_PT_PA);
    paging::register_hooks(&PAGING_HOOKS);
    process::register_hooks(&PROCESS_HOOKS);
    traps::register_hooks(&TRAP_HOOKS);

    exceptions::register_sync_handler(traps::on_sync_exception);
    exceptions::register_irq_handler(irq::on_irq);
    exceptions::register_fiq_handler(traps::on_fiq);
    exceptions::register_serror_handler(traps::on_serror_exception);
    exceptions::register_svc_handler(traps::on_svc);

    init_early_heap();
    if boot.dtb_ptr() == 0 {
        park_cpu();
    }
    // SAFETY: ARM64 firmware passes a readable FDT in x0, reserved before PMM allocation.
    let Ok(tree) = (unsafe { Fdt::from_raw(boot.dtb_ptr() as *const u8) }) else {
        park_cpu()
    };
    if let Some(method) = tree.psci_method() {
        let _ = power::set_reset_method(method);
    }
    let Some(machine) = platform::discover(&tree) else {
        panic!("unsupported firmware device tree");
    };
    let psci = platform::psci_for(&machine, tree.psci_method());
    psci::set_reset_client(psci);
    let Some(mut memory) = memory::BootMemory::discover(
        &tree,
        boot.dtb_ptr(),
        platform::has_strict_mmio(&machine),
        |f| platform::for_each_machine_mmio(&machine, f),
        |f| platform::for_each_machine_buffer(&machine, f),
    ) else {
        panic!("invalid boot memory map");
    };
    platform::bind(&machine, &tree);
    log::set_level(LogLevel::Info);
    let plat = platform::info();
    let args = tree.chosen_bootargs().unwrap_or("");
    let option = |key: &str| args.split_ascii_whitespace().any(|s| s == key);
    let reset_test = option("rusnux.reset-test=1");
    let heartbeat_test = if option("rusnux.heartbeat-test=1") {
        Some(32)
    } else if plat.allow_short_heartbeat && option("rusnux.heartbeat-test=short") {
        Some(4)
    } else {
        None
    };
    if plat.supervised_boot || reset_test || heartbeat_test.is_some() {
        if timer::frequency_hz() == 0 {
            panic!("unavailable architectural counter");
        }
        let smp = platform::start_watchdog(&psci, boot.cpu_id());
        let ready = watchdog::ready();
        if plat.supervised_boot {
            if !ready {
                panic!("no watchdog supervisor");
            }
            platform::early_init();
            watchdog::progress();
            platform::init_console(watchdog::progress);
            watchdog::progress();
        }
        log_info!(
            "smp",
            "attempted={} online={} mask=0x{:x} errs={} reset_cpu_live={}",
            smp.attempted,
            smp.online_count,
            smp.online_mask,
            smp.errors,
            ready
        );
        if !ready {
            log_warn!("recovery", "no reset CPU, stopping boot");
            power::system_off();
        }
        if reset_test {
            watchdog_tests::test_reset();
        }
    }

    let midr = MidrInfo::decode(boot.cpu_info());
    kprintln!("================================================================");
    kprintln!(
        "  Rusnux v0.1.0 ({} no_std, zero-Linux Rust kernel)",
        rusnux_arch::abi::ARCH_NAME
    );
    kprintln!(
        "  Board: {} | Multi-platform DT-driven architecture",
        platform::board_name()
    );
    kprintln!("================================================================");
    platform::report_early_devices(&machine);

    log_info!(
        "boot",
        "entry_el=EL{} mpidr=0x{:x} midr=0x{:08x} (impl=0x{:02x} part=0x{:03x}) dtb=0x{:x}",
        boot.privilege_level(),
        boot.cpu_id(),
        boot.cpu_info(),
        midr.implementer,
        midr.part_num,
        boot.dtb_ptr()
    );
    log_info!(
        "timer",
        "CNTFRQ_EL0={} Hz uptime={} us",
        timer::frequency_hz(),
        timer::uptime_us()
    );

    rusnux_kernel_core::rng::seed_global_rng_from_fdt(&tree);
    let (psci_maj, psci_min) = psci.version();
    log_info!(
        "psci",
        "conduit={:?} version={}.{}",
        psci.conduit(),
        psci_maj,
        psci_min
    );

    let initrd = if plat.load_initrd {
        match initramfs::locate(&tree, &memory) {
            Ok(found) => found,
            Err(e) => {
                log_warn!("initramfs", "{}", e);
                power::system_off();
            }
        }
    } else {
        None
    };
    if let Some(r) = initrd {
        memory.reserved.push(r);
    }
    watchdog::progress();
    let (total_ram, reserved_bytes) = {
        let mut pmm = rusnux_kernel_core::mm::pmm::PMM.lock();
        for r in &memory.ram {
            pmm.add_ram_region(r.base, r.size);
        }
        pmm.reserve_region(memory.image.base, memory.image.size);
        if memory.dtb.size != 0 {
            pmm.reserve_region(memory.dtb.base, memory.dtb.size);
        }
        for r in &memory.reserved {
            pmm.reserve_region(r.base, r.size);
        }
        let stats = pmm.stats();
        (stats.total_ram_bytes, stats.reserved_bytes)
    };
    if plat.supervised_boot {
        paging::enable_early_mmu(&memory);
        watchdog::progress();
    }
    let heap_stats = GLOBAL_HEAP.stats();
    log_info!(
        "mm",
        "image=0x{:x}..0x{:x} ({} KiB) ram={} MiB reserved={} KiB heap={} KiB",
        memory.image.base,
        memory.image.end(),
        memory.image.size / 1024,
        total_ram / (1024 * 1024),
        reserved_bytes / 1024,
        heap_stats.total_bytes / 1024
    );

    platform::init_irq(&machine);
    watchdog::progress();
    if plat.supervised_boot {
        // SAFETY: The observer CPU waits for enable_buttons before accessing polled buses.
        unsafe { platform::init_devices() };
        if plat.has_button_observer && !reboot::enable_buttons() {
            panic!("button CPU did not respond");
        }
        watchdog::progress();
        log_info!(
            "recovery",
            "buttons active, heartbeat timeout 3s, hardware backup 6s"
        );
        if let Some(seconds) = heartbeat_test {
            watchdog_tests::test_heartbeat(seconds);
        }
        if option("rusnux.wdt-test=1") {
            watchdog_tests::test_hardware();
        }
    }
    log_info!(
        "irq",
        "GIC initialized (SCTLR_EL1=0x{:x})",
        mmu::paging_status()
    );

    // The DTB stays reserved and identity-mapped, so `sysfs` can borrow it.
    rusnux_kernel_core::of_kobj::publish_firmware_tree(tree.as_bytes());

    // Initialize VFS mounts and global syscall runtime before smoke tests / EL0.
    init_task::init_task();

    #[cfg(feature = "selftests")]
    let summary = {
        let dtb_opt = if boot.dtb_ptr() != 0 {
            Some(boot.dtb_ptr())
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

        watchdog::progress();
        selftests::run_driver_smoke_checks();
        watchdog::progress();
        summary
    };

    let smoke_result = if plat.load_initrd {
        if let Some(r) = initrd {
            // SAFETY: The firmware range is inside identity RAM, excluded from PMM and
            // disjoint from the running Image and DTB. The archive is never mutated.
            let data = unsafe { core::slice::from_raw_parts(r.base as *const u8, r.size as usize) };
            if option("rusnux.el0-probe=1") || heartbeat_test.is_some() {
                let gic = platform::virt_irq_controller(&machine)
                    .and_then(|(gic, v3)| v3.then_some(gic));
                let probe_res = initramfs::RamFs::parse(data).and_then(|fs| {
                    let path = boot_arg(args, "rdinit").unwrap_or("/init");
                    fs.executable(path)
                        .map(|bytes| init_smoke::run_el0_init_smoke(bytes, gic))
                });
                Some(probe_res.unwrap_or(false))
            } else {
                let preempt_gic = platform::virt_irq_controller(&machine).map(|(gic, _)| gic);
                let rc = initramfs::RamFs::parse(data)
                    .ok_or(rusnux_linux_compat::errno::Errno::EINVAL)
                    .and_then(|fs| {
                        run_init_process(
                            fs,
                            args,
                            option("rusnux.trace=1"),
                            preempt_gic,
                            platform::timer_ppis(),
                        )
                    });
                log_info!("init", "shell exit={:?}", rc);
                Some(rc == Ok(0))
            }
        } else {
            log_info!("init", "no initramfs supplied; skipping EL0 init");
            None
        }
    } else {
        let el0_test = option("rusnux.el0-test=1");
        let root = do_mounts::root_label(args);
        if root.is_some() || el0_test {
            if let Err(e) = exec::probe_recovery(&memory) {
                log_warn!("recovery", "EL0 blocked: {}", e);
                Some(false)
            } else if el0_test {
                Some(true)
            } else {
                root.map(|label| kernel_init(&memory, label, args))
            }
        } else {
            // SAFETY: Verified platform, identity-mapped device registers, boot CPU only.
            unsafe { platform::probe_platform() };
            None
        }
    };

    #[cfg(feature = "selftests")]
    if summary.all_passed() && smoke_result != Some(false) {
        kprintln!(
            "[SELFTEST] ALL PASSED ({}/{})",
            summary.passed,
            summary.total
        );
    } else {
        kprintln!(
            "[SELFTEST] FAILED ({} failed / {} total, init_smoke={:?})",
            summary.failed,
            summary.total,
            smoke_result
        );
    }
    #[cfg(not(feature = "selftests"))]
    if smoke_result == Some(false) {
        log_warn!("init", "boot smoke failed (init_smoke={:?})", smoke_result);
    }

    if !plat.supervised_boot {
        if let Some(seconds) = heartbeat_test {
            watchdog_tests::test_heartbeat(seconds);
        }
        if option("rusnux.panic-test=1") {
            let _runtime = RUNTIME.lock();
            panic!("injected kernel panic");
        }
        if option("rusnux.fault-test=1") {
            power::debug_break();
            log_warn!("recovery", "FAILED fatal trap returned");
        }
        log_info!("power", "requesting PSCI SYSTEM_OFF");
        power::system_off();
    }

    if let Some(secs) = plat.auto_reset_seconds {
        log_info!("power", "auto-reset armed: rebooting in {}s", secs);
        for rem in (1..=secs).rev() {
            kprintln!("[AUTO-RESET] rebooting in {}s (storage read-only)...", rem);
            watchdog::progress();
            platform::wait_ms(1000);
        }
        platform::flush_persistent_logs();
        log_info!("power", "requesting PSCI SYSTEM_RESET now");
        reboot::emergency_restart();
    }

    log_info!("idle", "entering low-power WFI loop");
    loop {
        power::idle_cpu();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    reboot::panic_reboot(info)
}
