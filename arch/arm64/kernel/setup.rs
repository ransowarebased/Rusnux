#![no_std]
//! Bind platform resources after validating the firmware tree.
//!
//! All board-specific feature gates (`mach-qemu-virt`, `board-sm6125-ginkgo`)
//! are isolated in this crate so trap, memory, watchdog, recovery, and init
//! code operate exclusively through generic [`PlatformInfo`] and [`PlatformOps`].

#[cfg(feature = "board-sm6125-ginkgo")]
extern crate alloc;

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicUsize, Ordering};
use rusnux_arch_aarch64::gic::{Gic, GicV2, GicV3, InterruptController};
use rusnux_arch_aarch64::once::Once;
use rusnux_arch_aarch64::psci::PsciClient;
use rusnux_arch_aarch64::smp::{self, mpidr_affinity_key, SmpReport, MAX_CPUS};
use rusnux_arch_aarch64::{barrier, cacheflush, cputype, irq, sysreg, timer};
use rusnux_kernel_core::fdt;
pub use rusnux_kernel_core::platform_ops::PlatformInfo;
use rusnux_kernel_core::platform_ops::{self, PlatformOps};

pub use rusnux_arm_smccc::devtree as matching;

#[cfg(feature = "board-sm6125-ginkgo")]
use rusnux_board_sm6125_ginkgo as phone;
#[cfg(feature = "mach-qemu-virt")]
use rusnux_board_qemu_virt as virt;

#[cfg(feature = "board-sm6125-ginkgo")]
pub type BoardData = alloc::boxed::Box<phone::resources::Resources>;
#[cfg(not(feature = "board-sm6125-ginkgo"))]
pub type BoardData = ();

/// Platform-parameterized DT machine match result.
pub type Machine = matching::Machine<BoardData>;

fn for_each_mmio_dyn(f: &mut dyn FnMut(usize, usize)) {
    for_each_mmio(f);
}

fn for_each_non_cacheable_dyn(f: &mut dyn FnMut(usize, usize)) {
    for_each_non_cacheable(f);
}

static PLATFORM_OPS: PlatformOps = PlatformOps {
    info,
    poll_console,
    pet_hw_watchdog,
    arm_hw_watchdog,
    wait_ms,
    reset_requested,
    try_emergency_reset,
    try_record_panic,
    notify_mmu_enabled,
    for_each_mmio: for_each_mmio_dyn,
    for_each_non_cacheable: for_each_non_cacheable_dyn,
};

const KIND_NONE: u8 = 0;
const KIND_VIRT: u8 = 1;
const KIND_BOARD: u8 = 2;

static PLATFORM_KIND: AtomicU8 = AtomicU8::new(KIND_NONE);
static VIRT_READY: AtomicBool = AtomicBool::new(false);
static DISCOVERED_CPUS: Once<([u64; MAX_CPUS], usize)> = Once::new();

const NO_CPU: usize = usize::MAX;
static WATCHDOG_TIME_CPU: AtomicUsize = AtomicUsize::new(NO_CPU);
static WATCHDOG_KEY_CPU: AtomicUsize = AtomicUsize::new(NO_CPU);
static WATCHDOG_WORKER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

#[inline]
pub fn clean_for_secondary<T>(val: &T) {
    #[cfg(target_arch = "aarch64")]
    if (sysreg::read_sctlr_el1() & sysreg::sctlr::C) != 0 {
        cacheflush::clean_dcache_range(core::ptr::from_ref(val) as usize, core::mem::size_of::<T>());
    }
    #[cfg(not(target_arch = "aarch64"))]
    let _ = val;
}

#[inline]
fn platform_kind() -> u8 {
    PLATFORM_KIND.load(Ordering::Acquire)
}

/// Discovers a supported machine from the firmware FDT.
pub fn discover(tree: &fdt::Fdt<'_>) -> Option<Machine> {
    let m = matching::Machine::discover_with(tree, |_t| {
        #[cfg(feature = "board-sm6125-ginkgo")]
        {
            phone::resources::Resources::discover(_t).map(alloc::boxed::Box::new)
        }
        #[cfg(not(feature = "board-sm6125-ginkgo"))]
        {
            None
        }
    })?;
    #[cfg(not(feature = "mach-qemu-virt"))]
    if matches!(m, matching::Machine::Virt { .. }) {
        return None;
    }
    Some(m)
}

/// Selects the PSCI client appropriate for `machine` and the DT `psci/method`.
pub fn psci_for(machine: &Machine, method: Option<&str>) -> PsciClient {
    match machine {
        matching::Machine::Virt { .. } => {
            #[cfg(feature = "mach-qemu-virt")]
            {
                virt::psci_client(method)
            }
            #[cfg(not(feature = "mach-qemu-virt"))]
            {
                method
                    .and_then(PsciClient::from_method_str)
                    .unwrap_or_else(|| PsciClient::new(rusnux_arch_aarch64::Conduit::Hvc))
            }
        }
        matching::Machine::Board(_) => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            {
                phone::psci_client(method)
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            {
                method
                    .and_then(PsciClient::from_method_str)
                    .unwrap_or_else(|| PsciClient::new(rusnux_arch_aarch64::Conduit::Smc))
            }
        }
    }
}

/// Binds the discovered machine, probes registered DT platform drivers, and
/// exposes console and platform hooks.
pub fn bind(machine: &Machine, tree: &fdt::Fdt<'_>) {
    match machine {
        matching::Machine::Virt { uart, .. } => {
            let bound = rusnux_drivers::probe_dt_drivers(tree);
            if bound == 0 {
                #[cfg(feature = "mach-qemu-virt")]
                // SAFETY: OF matched an enabled PL011 within the identity window on virt.
                unsafe {
                    virt::bind_console(*uart);
                }
            }
            #[cfg(not(feature = "mach-qemu-virt"))]
            let _ = uart;
            VIRT_READY.store(true, Ordering::Release);
            PLATFORM_KIND.store(KIND_VIRT, Ordering::Release);
        }
        matching::Machine::Board(resources) => {
            let _ = rusnux_drivers::probe_dt_drivers(tree);
            #[cfg(feature = "board-sm6125-ginkgo")]
            // SAFETY: The boot CPU has sole ownership of the firmware-described hardware.
            unsafe {
                phone::bind(resources.clone());
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            let _ = resources;
            PLATFORM_KIND.store(KIND_BOARD, Ordering::Release);
        }
    }
    platform_ops::register(&PLATFORM_OPS);
    discover_cpus(machine, tree);
    clean_for_secondary(&PLATFORM_KIND);
    clean_for_secondary(&VIRT_READY);
}

fn discover_cpus(machine: &Machine, tree: &fdt::Fdt<'_>) {
    let mut mpidrs = [0u64; MAX_CPUS];
    let mut count = 0usize;
    match machine {
        matching::Machine::Board(_) => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            for &m in phone::cpu_mpidrs().iter().take(MAX_CPUS) {
                mpidrs[count] = m;
                count += 1;
            }
            if count == 0 {
                count = tree.cpu_mpidrs(&mut mpidrs);
            }
        }
        matching::Machine::Virt { .. } => {
            count = tree.cpu_mpidrs(&mut mpidrs);
        }
    }
    if count == 0 {
        mpidrs[0] = mpidr_affinity_key(cputype::read_mpidr_el1());
        count = 1;
    }
    let _ = DISCOVERED_CPUS.call_once(|| (mpidrs, count));
    clean_for_secondary(&DISCOVERED_CPUS);
}

/// Initializes the machine's interrupt controller distributor and boot CPU interface.
pub fn init_irq(machine: &Machine) {
    fn init(gic: Gic) {
        gic.init_distributor();
        gic.init_cpu_interface();
        let ppis = timer_ppis().unwrap_or((
            timer::VIRTUAL_TIMER_PPI,
            timer::PHYSICAL_TIMER_PPI,
        ));
        let _ = irq::init_preempt_route(gic, ppis);
        smp::mark_cpu_ipi_ready(0);
    }
    match machine {
        matching::Machine::Board(_) => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            {
                init(Gic::V3(phone::interrupt_controller()));
            }
        }
        matching::Machine::Virt { dist, cpu, v3, .. } => {
            // SAFETY: The enabled GIC node provided both register windows on virt.
            let gic = unsafe {
                if *v3 {
                    Gic::V3(GicV3::new(*dist, *cpu))
                } else {
                    Gic::V2(GicV2::new(*dist, *cpu))
                }
            };
            init(gic);
        }
    }
}

/// Returns whether strict 2 MiB overlap validation applies to `machine`.
pub fn has_strict_mmio(machine: &Machine) -> bool {
    matches!(machine, matching::Machine::Board(_))
}

/// Iterates device MMIO regions described by `machine` prior to `bind()`.
pub fn for_each_machine_mmio(machine: &Machine, mut f: impl FnMut(u64, u64)) {
    match machine {
        matching::Machine::Board(hw) => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            for r in hw.mmio() {
                f(r.base, r.size);
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            {
                let _ = (hw, &mut f);
            }
        }
        matching::Machine::Virt { .. } => {
            let _ = &mut f;
        }
    }
}

/// Iterates reserved non-cacheable buffer regions described by `machine` prior to `bind()`.
pub fn for_each_machine_buffer(machine: &Machine, mut f: impl FnMut(u64, u64)) {
    match machine {
        matching::Machine::Board(hw) => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            for r in hw.buffers() {
                f(r.base, r.size);
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            {
                let _ = (hw, &mut f);
            }
        }
        matching::Machine::Virt { .. } => {
            let _ = &mut f;
        }
    }
}

/// Iterates MMIO ranges `(base, size)` to identity-map after `bind()`.
pub fn for_each_mmio(mut f: impl FnMut(usize, usize)) {
    match platform_kind() {
        KIND_BOARD => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            for (base, size) in phone::boot::mmio() {
                f(base, size);
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            let _ = &mut f;
        }
        KIND_VIRT => {
            #[cfg(feature = "mach-qemu-virt")]
            for &(base, size) in virt::boot::MMIO {
                f(base, size);
            }
            #[cfg(not(feature = "mach-qemu-virt"))]
            let _ = &mut f;
        }
        _ => {}
    }
}

/// Iterates reserved non-cacheable ranges `(base, size)` to identity-map after `bind()`.
pub fn for_each_non_cacheable(mut f: impl FnMut(usize, usize)) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        for (base, size) in phone::boot::non_cacheable() {
            f(base, size);
        }
        #[cfg(not(feature = "board-sm6125-ginkgo"))]
        let _ = &mut f;
    }
}

/// Returns static platform capabilities and policy flags for the bound machine.
pub fn info() -> PlatformInfo {
    match platform_kind() {
        KIND_BOARD => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            let auto_reset_seconds = phone::auto_reset_seconds();
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            let auto_reset_seconds = None;
            PlatformInfo {
                supervised_boot: true,
                sole_runtime_owner: true,
                probe_el0_timeout: false,
                route_child_faults: false,
                has_button_observer: true,
                auto_reset_seconds,
                ram_window: None,
                allow_short_heartbeat: false,
                load_initrd: false,
            }
        }
        KIND_VIRT => {
            #[cfg(feature = "mach-qemu-virt")]
            let ram_window = Some(virt::boot::RAM_WINDOW);
            #[cfg(not(feature = "mach-qemu-virt"))]
            let ram_window = None;
            PlatformInfo {
                supervised_boot: false,
                sole_runtime_owner: false,
                probe_el0_timeout: true,
                route_child_faults: true,
                has_button_observer: false,
                auto_reset_seconds: None,
                ram_window,
                allow_short_heartbeat: true,
                load_initrd: true,
            }
        }
        _ => PlatformInfo {
            supervised_boot: false,
            sole_runtime_owner: false,
            probe_el0_timeout: false,
            route_child_faults: false,
            has_button_observer: false,
            auto_reset_seconds: None,
            ram_window: None,
            allow_short_heartbeat: false,
            load_initrd: false,
        },
    }
}

/// Returns the bound board name for boot banners.
pub fn board_name() -> &'static str {
    match platform_kind() {
        KIND_BOARD => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            {
                phone::BOARD_NAME
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            {
                "unknown-board"
            }
        }
        KIND_VIRT => {
            #[cfg(feature = "mach-qemu-virt")]
            {
                virt::BOARD_NAME
            }
            #[cfg(not(feature = "mach-qemu-virt"))]
            {
                "unknown-virt"
            }
        }
        _ => "unknown",
    }
}

/// Returns the firmware DT-discovered CPU MPIDRs for SMP bring-up.
pub fn cpu_mpidrs() -> &'static [u64] {
    DISCOVERED_CPUS
        .get()
        .map_or(&[], |(arr, len)| &arr[..*len])
}

/// Returns virtual and physical timer PPI INTIDs for the bound platform, if known.
pub fn timer_ppis() -> Option<(u32, u32)> {
    match platform_kind() {
        KIND_BOARD => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            {
                phone::boot::timer_ppis()
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            {
                None
            }
        }
        KIND_VIRT => {
            #[cfg(feature = "mach-qemu-virt")]
            {
                Some((
                    virt::TIMER_PPI_VIRTUAL,
                    rusnux_arch_aarch64::timer::PHYSICAL_TIMER_PPI,
                ))
            }
            #[cfg(not(feature = "mach-qemu-virt"))]
            {
                None
            }
        }
        _ => None,
    }
}

/// Returns the board's interrupt controller handle as a version-neutral [`rusnux_arch_aarch64::Gic`].
pub fn irq_controller() -> Option<rusnux_arch_aarch64::Gic> {
    match platform_kind() {
        KIND_BOARD => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            {
                Some(rusnux_arch_aarch64::Gic::V3(phone::interrupt_controller()))
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            {
                None
            }
        }
        KIND_VIRT => {
            #[cfg(feature = "mach-qemu-virt")]
            {
                Some(rusnux_arch_aarch64::Gic::V2(virt::interrupt_controller()))
            }
            #[cfg(not(feature = "mach-qemu-virt"))]
            {
                None
            }
        }
        _ => None,
    }
}

/// Constructs a version-neutral [`rusnux_arch_aarch64::Gic`] for a DT-matched `Virt` machine.
///
/// Returns `Some((gic, is_v3))` for `Machine::Virt`, or `None` for non-virt machines.
pub fn virt_irq_controller(machine: &Machine) -> Option<(rusnux_arch_aarch64::Gic, bool)> {
    match machine {
        matching::Machine::Virt { dist, cpu, v3, .. } => {
            // SAFETY: Same DT-validated register windows used by `init_irq`.
            let gic = unsafe {
                if *v3 {
                    rusnux_arch_aarch64::Gic::V3(GicV3::new(*dist, *cpu))
                } else {
                    rusnux_arch_aarch64::Gic::V2(GicV2::new(*dist, *cpu))
                }
            };
            Some((gic, *v3))
        }
        matching::Machine::Board(_) => None,
    }
}

/// Performs early platform hardware initialization before consoles are enabled.
pub fn early_init() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::early_init();
    }
}

/// Initializes platform console transports.
pub fn init_console(progress: fn()) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::init_console(progress);
        #[cfg(not(feature = "board-sm6125-ginkgo"))]
        let _ = progress;
    }
}

/// Logs early platform device discovery diagnostics.
pub fn report_early_devices(machine: &Machine) {
    match machine {
        matching::Machine::Board(_) => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            phone::boot::report_early_devices();
        }
        matching::Machine::Virt {
            uart,
            dist,
            cpu,
            v3,
        } => {
            rusnux_kernel_core::log_info!(
                "of",
                "PL011={:#x} GICv{}={:#x}/{:#x}",
                uart,
                if *v3 { 3 } else { 2 },
                dist,
                cpu
            );
        }
    }
}

/// Performs post-IRQ platform device initialization.
///
/// # Safety
/// Must be called once on the boot CPU before handing polled buses to workers.
pub unsafe fn init_devices() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        // SAFETY: Caller holds exclusive access to boot-time platform buses.
        unsafe {
            phone::boot::init_devices();
        }
    }
}

/// Notifies the platform layer that the early kernel MMU is now active.
pub fn notify_mmu_enabled() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::mmu_enabled();
    }
}

/// Services the early console transport (lock-free or bounded poll).
pub fn poll_console() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::poll_console();
    }
}

/// Services polled platform I/O during storage reads.
pub fn poll_io() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::poll();
    }
}

/// Checks whether a hardware emergency reset button is pressed.
pub fn reset_requested() -> Option<bool> {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        {
            return phone::boot::reset_requested();
        }
    }
    None
}

/// Reloads the platform hardware watchdog, if present.
pub fn pet_hw_watchdog() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::pet_hw_watchdog();
    }
}

/// Arms the platform hardware watchdog, if present.
pub fn arm_hw_watchdog(bark_secs: u32, bite_secs: u32) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::arm_hw_watchdog(bark_secs, bite_secs);
        #[cfg(not(feature = "board-sm6125-ginkgo"))]
        let _ = (bark_secs, bite_secs);
    }
}

/// Waits for `ms` milliseconds while keeping console and recovery paths alive.
pub fn wait_ms(ms: u64) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        {
            phone::boot::wait_ms(ms);
            return;
        }
    }
    rusnux_arch_aarch64::timer::delay_ms(ms);
}

/// Flushes persistent platform logs prior to reset.
pub fn flush_persistent_logs() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::flush_persistent_logs();
    }
}

/// Invoke a board-specific emergency reset when available.
pub fn try_emergency_reset() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::emergency_reset();
    }
    #[cfg(feature = "mach-qemu-virt")]
    if platform_kind() == KIND_VIRT {
        virt::emergency_reset();
    }
}

/// Probes the platform's root block device, if supported.
///
/// # Safety
/// Must be called once on the boot CPU after IRQ setup.
pub unsafe fn probe_root_device() -> Option<rusnux_drv_storage::SdhciHost> {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        // SAFETY: Caller runs once on boot CPU with exclusive controller access.
        return unsafe { phone::boot::probe_root_device() };
    }
    None
}

/// Reports controller diagnostics after a successful GPT scan.
pub fn report_scan(disk: &rusnux_drv_storage::SdhciHost) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::report_scan(disk);
        #[cfg(not(feature = "board-sm6125-ginkgo"))]
        let _ = disk;
    } else {
        let _ = disk;
    }
}

/// Reports controller diagnostics after a failed GPT scan.
pub fn report_scan_failure(disk: &rusnux_drv_storage::SdhciHost) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::report_scan_failure(disk);
        #[cfg(not(feature = "board-sm6125-ginkgo"))]
        let _ = disk;
    } else {
        let _ = disk;
    }
}

/// Reports final storage diagnostics when no boot partition is found.
pub fn report_storage(disk: &rusnux_drv_storage::SdhciHost) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::report_storage(disk);
        #[cfg(not(feature = "board-sm6125-ginkgo"))]
        let _ = disk;
    } else {
        let _ = disk;
    }
}

/// Runs optional platform diagnostics after storage discovery.
///
/// # Safety
/// Must run on the boot CPU with mapped device windows.
pub unsafe fn probe_platform() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        // SAFETY: Caller runs on boot CPU with mapped platform windows.
        unsafe {
            phone::boot::probe_platform();
        }
    }
}

/// Record the panic without waiting on a console lock. Some boards reset here.
pub fn try_record_panic(message: &str) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        {
            phone::try_record_panic(message);
            phone::emergency_reset();
        }
    }
    #[cfg(feature = "mach-qemu-virt")]
    if VIRT_READY.load(Ordering::Acquire) {
        virt::try_record_panic(message);
    }
    #[cfg(not(feature = "mach-qemu-virt"))]
    let _ = message;
}

fn secondary_cpu_entry(cpu: usize, mpidr: u64) -> ! {
    if cpu == WATCHDOG_TIME_CPU.load(Ordering::Acquire)
        || cpu == WATCHDOG_KEY_CPU.load(Ordering::Acquire)
    {
        let ptr = WATCHDOG_WORKER.load(Ordering::Acquire);
        if !ptr.is_null() {
            // SAFETY: Only `start_watchdog` writes `SecondaryEntryFn` pointers to `WATCHDOG_WORKER`.
            let worker: smp::SecondaryEntryFn = unsafe { core::mem::transmute(ptr) };
            worker(cpu, mpidr)
        }
        rusnux_arch_aarch64::boot::park_cpu()
    }

    let root = smp::wait_and_enable_secondary_mmu();
    rusnux_kernel_core::set_current_root_pt_for(cpu, root);
    let gic = smp::wait_for_ipi_controller();
    gic.init_cpu_interface();
    timer::disable_physical_timer();
    timer::disable_virtual_timer();
    smp::mark_cpu_ipi_ready(cpu);
    rusnux_kernel_core::task::secondary_sched_loop(cpu)
}

/// Select secondary CPUs by affinity and launch watchdog workers (uncached)
/// alongside scheduler workers for any remaining CPUs via PSCI.
pub fn start_watchdog(psci: &PsciClient, boot: u64) -> SmpReport {
    let cpus = cpu_mpidrs();
    let mut sec = cpus
        .iter()
        .take(MAX_CPUS)
        .enumerate()
        .filter(|(_, id)| mpidr_affinity_key(**id) != mpidr_affinity_key(boot))
        .map(|(i, _)| i);
    let time_cpu = sec.next().unwrap_or(NO_CPU);
    let key_cpu = if info().has_button_observer {
        sec.next().unwrap_or(NO_CPU)
    } else {
        NO_CPU
    };
    let ids = cpus
        .iter()
        .take(MAX_CPUS)
        .enumerate()
        .filter(|(_, id)| mpidr_affinity_key(**id) != mpidr_affinity_key(boot))
        .map(|(i, _)| i);
    let worker = rusnux_kernel_core::watchdog::prepare(ids);
    WATCHDOG_TIME_CPU.store(time_cpu, Ordering::Release);
    WATCHDOG_KEY_CPU.store(key_cpu, Ordering::Release);
    WATCHDOG_WORKER.store(worker as *mut (), Ordering::Release);
    clean_for_secondary(&WATCHDOG_TIME_CPU);
    clean_for_secondary(&WATCHDOG_KEY_CPU);
    clean_for_secondary(&WATCHDOG_WORKER);
    barrier::dsb_sy();
    smp::inherit_secondary_exception_vectors();
    smp::register_secondary_entry(secondary_cpu_entry);
    smp::bring_up_secondaries(psci, boot, cpus, 20_000, timer::delay_us)
}

/// Brings up all DT-discovered secondary CPUs via PSCI to join the SMP scheduler.
pub fn start_smp(psci: &PsciClient, boot: u64) -> SmpReport {
    let cpus = cpu_mpidrs();
    WATCHDOG_TIME_CPU.store(NO_CPU, Ordering::Release);
    WATCHDOG_KEY_CPU.store(NO_CPU, Ordering::Release);
    WATCHDOG_WORKER.store(core::ptr::null_mut(), Ordering::Release);
    clean_for_secondary(&WATCHDOG_TIME_CPU);
    clean_for_secondary(&WATCHDOG_KEY_CPU);
    clean_for_secondary(&WATCHDOG_WORKER);
    barrier::dsb_sy();
    smp::inherit_secondary_exception_vectors();
    smp::register_secondary_entry(secondary_cpu_entry);
    smp::bring_up_secondaries(psci, boot, cpus, 20_000, timer::delay_us)
}

/// Returns the bitmask of online secondary CPUs assigned to the SMP scheduler
/// (excluding CPU 0 and any uncached watchdog/button observer CPUs).
pub fn expected_sched_cpu_mask() -> u64 {
    let mut mask = smp::online_cpu_mask() & !1u64;
    let time_cpu = WATCHDOG_TIME_CPU.load(Ordering::Acquire);
    if time_cpu < MAX_CPUS {
        mask &= !(1u64 << time_cpu);
    }
    let key_cpu = WATCHDOG_KEY_CPU.load(Ordering::Acquire);
    if key_cpu < MAX_CPUS {
        mask &= !(1u64 << key_cpu);
    }
    mask
}

/// Waits up to `timeout_us` for all scheduler secondary CPUs to enable their
/// MMU and GIC CPU interfaces and report IPI-ready.
pub fn wait_for_sched_cpus_ready(timeout_us: u64) -> u64 {
    let expected = expected_sched_cpu_mask();
    if expected == 0 {
        return 0;
    }
    let freq = timer::frequency_hz();
    if freq != 0 {
        let start = timer::ticks();
        let limit = timer::us_to_ticks(timeout_us);
        while (smp::ipi_ready_mask() & expected) != expected {
            if timer::ticks().wrapping_sub(start) >= limit {
                break;
            }
            core::hint::spin_loop();
        }
    } else {
        for _ in 0..5_000_000 {
            if (smp::ipi_ready_mask() & expected) == expected {
                break;
            }
            core::hint::spin_loop();
        }
    }
    smp::ipi_ready_mask() & expected
}
