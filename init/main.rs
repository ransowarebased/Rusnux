#![no_std]
#![no_main]

//! `rusnux` — ARM64 kernel image of Rusnux. The x86-64 image is `arch/x86`.
//!
//! One relocatable Image binds the BSP using the bootloader FDT.

extern crate alloc;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rusnux_arch::{
    boot::park_cpu, cputype, cputype::MidrInfo, irq, mmu, power, psci_ctl as psci, smp, timer,
    BootInfo,
};
use rusnux_arm64_mm::{init as memory, paging, ptdump};
use rusnux_arm64_process as process;
use rusnux_arm64_traps as traps;
use rusnux_kernel_core::fdt::Fdt;
use rusnux_kernel_core::log::{self, LogLevel};
use rusnux_kernel_core::mm::heap::GLOBAL_HEAP;
use rusnux_kernel_core::runtime::RUNTIME;
use rusnux_kernel_core::{kprintln, log_info, log_warn, reboot, tick, watchdog};
use rusnux_linux_compat::errno::Errno;
use rusnux_platform as platform;
#[cfg(feature = "selftests")]
use rusnux_kernel_selftests::kernel as selftest;
use rusnux_kernel_selftests::watchdog as watchdog_tests;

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
    // SAFETY: The boot CPU uses the same platform windows as early paging.
    let init = unsafe {
        rusnux_kernel_core::prepare_init(
            rusnux_kernel_core::UserLayout::new(
                ram,
                mmio,
                Some(memory::sections::text()),
                alloc::vec![memory::sections::rodata()],
            ),
            initramfs::mount(fs)?,
            bytes,
            &[path],
            &["PATH=/sbin:/bin", "HOME=/"],
        )?
    };
    ptdump::check_wx().map_err(|_| Errno::EFAULT)?;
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
        }
        platform::report_storage(&disk);
    }
    false
}

fn register_boot_pmm(memory: &memory::BootMemory) {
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
    paging::enable_early_mmu(memory);
    watchdog::progress();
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
}

static IPI_TEST_HITS: [AtomicUsize; smp::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; smp::MAX_CPUS];
static IPI_TEST_CPU: [AtomicUsize; smp::MAX_CPUS] =
    [const { AtomicUsize::new(usize::MAX) }; smp::MAX_CPUS];
static IPI_TEST_MPIDR: [AtomicU64; smp::MAX_CPUS] =
    [const { AtomicU64::new(0) }; smp::MAX_CPUS];

fn ipi_selftest_cb(cpu: usize) {
    if cpu < smp::MAX_CPUS {
        IPI_TEST_CPU[cpu].store(smp::cpu_id(), Ordering::Release);
        IPI_TEST_MPIDR[cpu].store(cputype::read_mpidr_el1(), Ordering::Release);
        IPI_TEST_HITS[cpu].fetch_add(1, Ordering::AcqRel);
    }
}

fn run_smp_ipi_selftest() -> bool {
    let expected = platform::expected_sched_cpu_mask();
    let ready = platform::wait_for_sched_cpus_ready(200_000);
    if expected == 0 {
        return true;
    }
    if ready != expected {
        log_warn!(
            "smp",
            "FAIL ipi_selftest ready=0x{:x} expected=0x{:x}",
            ready,
            expected
        );
        return false;
    }
    let mut tested = 0usize;
    let mut all_ok = true;
    for cpu in 1..smp::MAX_CPUS {
        if (ready & (1u64 << cpu)) == 0 {
            continue;
        }
        IPI_TEST_HITS[cpu].store(0, Ordering::Release);
        IPI_TEST_CPU[cpu].store(usize::MAX, Ordering::Release);
        IPI_TEST_MPIDR[cpu].store(0, Ordering::Release);
        let called = smp::smp_call_function_single(cpu, ipi_selftest_cb);
        let hits = IPI_TEST_HITS[cpu].load(Ordering::Acquire);
        let got_cpu = IPI_TEST_CPU[cpu].load(Ordering::Acquire);
        let got_mpidr = IPI_TEST_MPIDR[cpu].load(Ordering::Acquire);
        let want_mpidr = smp::read_cpu_mpidr(cpu).unwrap_or(u64::MAX);
        let ok = called
            && hits == 1
            && got_cpu == cpu
            && smp::mpidr_affinity_key(got_mpidr) == smp::mpidr_affinity_key(want_mpidr);
        if !ok {
            log_warn!(
                "smp",
                "FAIL ipi_selftest cpu={} called={} hits={} got_cpu={} mpidr=0x{:x}",
                cpu,
                called,
                hits,
                got_cpu,
                got_mpidr
            );
            all_ok = false;
        }
        tested += 1;
    }
    if all_ok {
        log_info!(
            "smp",
            "PASS ipi_selftest online={} tested={} mask=0x{:x} ipi_mask=0x{:x}",
            smp::online_cpu_count(),
            tested,
            smp::online_cpu_mask(),
            ready
        );
    }
    all_ok
}

#[cfg(feature = "selftests")]
fn run_boot_selftests(dtb_ptr: usize) -> selftest::SelfTestSummary {
    let dtb_opt = (dtb_ptr != 0).then_some(dtb_ptr);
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
}

fn locate_boot_initrd(
    load_initrd: bool,
    tree: &Fdt<'_>,
    memory: &mut memory::BootMemory,
) -> Option<memory::PhysRegion> {
    if !load_initrd {
        return None;
    }
    let initrd = match initramfs::locate(tree, memory) {
        Ok(found) => found,
        Err(e) => {
            log_warn!("initramfs", "{}", e);
            power::system_off();
        }
    };
    if let Some(r) = initrd {
        memory.initrd = r;
        memory.reserved.push(r);
    }
    initrd
}

fn init_supervised_devices(
    has_button_observer: bool,
    heartbeat_test: Option<u64>,
    args: &str,
) {
    // SAFETY: The observer CPU waits for enable_buttons before accessing polled buses.
    unsafe { platform::init_devices() };
    if has_button_observer && !reboot::enable_buttons() {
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
    if args.split_ascii_whitespace().any(|s| s == "rusnux.wdt-test=1") {
        watchdog_tests::test_hardware();
    }
}

fn run_block_workload(memory: &memory::BootMemory, args: &str) -> Option<bool> {
    let el0_test = args.split_ascii_whitespace().any(|s| s == "rusnux.el0-test=1");
    let root = do_mounts::root_label(args);
    if root.is_none() && !el0_test {
        // SAFETY: Verified platform, identity-mapped device registers, boot CPU only.
        unsafe { platform::probe_platform() };
        return None;
    }
    if let Err(e) = exec::probe_recovery(memory) {
        log_warn!("recovery", "EL0 blocked: {}", e);
        return Some(false);
    }
    if el0_test {
        return Some(true);
    }
    root.map(|label| kernel_init(memory, label, args))
}

fn finish_boot(
    supervised_boot: bool,
    auto_reset_seconds: Option<u64>,
    heartbeat_test: Option<u64>,
    args: &str,
) -> ! {
    let option = |key: &str| args.split_ascii_whitespace().any(|s| s == key);
    if !supervised_boot {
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

    if let Some(secs) = auto_reset_seconds {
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

fn print_boot_banner(
    boot: &BootInfo,
    machine: &platform::Machine,
    psci: &rusnux_arch::PsciClient,
) {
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
    platform::report_early_devices(machine);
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
    let (psci_maj, psci_min) = psci.version();
    log_info!(
        "psci",
        "conduit={:?} version={}.{}",
        psci.conduit(),
        psci_maj,
        psci_min
    );
}

fn run_initrd_workload(
    initrd: Option<memory::PhysRegion>,
    machine: &platform::Machine,
    args: &str,
    heartbeat_test: Option<u64>,
) -> Option<bool> {
    let Some(r) = initrd else {
        log_info!("init", "no initramfs supplied; skipping EL0 init");
        return None;
    };
    let option = |key: &str| args.split_ascii_whitespace().any(|s| s == key);
    // SAFETY: The firmware range is inside identity RAM, excluded from PMM and
    // disjoint from the running Image and DTB. The archive is never mutated.
    let data = unsafe { core::slice::from_raw_parts(r.base as *const u8, r.size as usize) };
    if option("rusnux.el0-probe=1") || heartbeat_test.is_some() {
        let gic = platform::virt_irq_controller(machine).and_then(|(gic, v3)| v3.then_some(gic));
        let probe_res = initramfs::RamFs::parse(data).and_then(|fs| {
            let path = boot_arg(args, "rdinit").unwrap_or("/init");
            fs.executable(path)
                .map(|bytes| init_smoke::run_el0_init_smoke(bytes, gic))
        });
        return Some(probe_res.unwrap_or(false));
    }
    let preempt_gic = platform::virt_irq_controller(machine).map(|(gic, _)| gic);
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

/// Primary Rust entry point invoked from the ARM64 boot stub in EL1.
///
/// Initializes trap vectors, early heap, console, FDT/PMM, GIC, VFS syscall runtime,
/// self-tests, optional SMP and block-device boot, and finally powers off, resets, or parks in WFI.
#[no_mangle]
pub extern "Rust" fn kernel_entry(boot: BootInfo) -> ! {
    process::register_timeout_frame_hooks();
    traps::trap_init();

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
    let watchdog_mode = plat.supervised_boot || reset_test || heartbeat_test.is_some();
    if watchdog_mode {
        if timer::frequency_hz() == 0 {
            panic!("unavailable architectural counter");
        }
        let smp_report = platform::start_watchdog(&psci, boot.cpu_id());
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
            smp_report.attempted,
            smp_report.online_count,
            smp_report.online_mask,
            smp_report.errors,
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

    print_boot_banner(&boot, &machine, &psci);
    rusnux_kernel_core::rng::seed_global_rng_from_fdt(&tree);

    let initrd = locate_boot_initrd(plat.load_initrd, &tree, &mut memory);
    watchdog::progress();
    register_boot_pmm(&memory);

    platform::init_irq(&machine);
    watchdog::progress();
    if !watchdog_mode {
        let smp_report = platform::start_smp(&psci, boot.cpu_id());
        log_info!(
            "smp",
            "attempted={} online={} mask=0x{:x} errs={}",
            smp_report.attempted,
            smp_report.online_count,
            smp_report.online_mask,
            smp_report.errors
        );
    }
    if plat.supervised_boot {
        init_supervised_devices(plat.has_button_observer, heartbeat_test, args);
    }
    log_info!(
        "irq",
        "GIC initialized (SCTLR_EL1=0x{:x})",
        mmu::paging_status()
    );
    let smp_ipi_ok = run_smp_ipi_selftest();

    // The DTB stays reserved and identity-mapped, so `sysfs` can borrow it.
    rusnux_kernel_core::of_kobj::publish_firmware_tree(tree.as_bytes());

    // Initialize VFS mounts and global syscall runtime before smoke tests / EL0.
    init_task::init_task();

    #[cfg(feature = "selftests")]
    let summary = run_boot_selftests(boot.dtb_ptr());

    let smoke_result = if plat.load_initrd {
        run_initrd_workload(initrd, &machine, args, heartbeat_test)
    } else {
        run_block_workload(&memory, args)
    };

    #[cfg(feature = "selftests")]
    if summary.all_passed() && smp_ipi_ok && smoke_result != Some(false) {
        kprintln!(
            "[SELFTEST] ALL PASSED ({}/{})",
            summary.passed,
            summary.total
        );
    } else {
        kprintln!(
            "[SELFTEST] FAILED ({} failed / {} total, smp_ipi={}, init_smoke={:?})",
            summary.failed,
            summary.total,
            smp_ipi_ok,
            smoke_result
        );
    }
    #[cfg(not(feature = "selftests"))]
    if !smp_ipi_ok || smoke_result == Some(false) {
        log_warn!(
            "init",
            "boot smoke failed (smp_ipi={}, init_smoke={:?})",
            smp_ipi_ok,
            smoke_result
        );
    }

    finish_boot(plat.supervised_boot, plat.auto_reset_seconds, heartbeat_test, args)
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    reboot::panic_reboot(info)
}
