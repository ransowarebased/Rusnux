//! Bind platform resources after validating the firmware tree.
//!
//! All board-specific feature gates (`mach-qemu-virt`, `board-sm6125-ginkgo`)
//! are isolated in this module so trap, memory, watchdog, recovery, and init
//! code operate exclusively through generic [`PlatformInfo`] and helper APIs.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use rusnux_arch_aarch64::gic::{GicV2, GicV3, InterruptController};
use rusnux_arch_aarch64::psci::{Conduit, PsciClient};
use rusnux_arch_aarch64::sysregs;
use rusnux_kernel_core::fdt;

#[path = "../../../drivers/of/platform.rs"]
mod matching;

#[cfg(feature = "board-sm6125-ginkgo")]
use rusnux_board_sm6125_ginkgo as phone;
#[cfg(feature = "mach-qemu-virt")]
use rusnux_board_qemu_virt as virt;

#[cfg(feature = "board-sm6125-ginkgo")]
pub(super) type BoardData = alloc::boxed::Box<phone::resources::Resources>;
#[cfg(not(feature = "board-sm6125-ginkgo"))]
pub(super) type BoardData = ();

/// Platform-parameterized DT machine match result.
pub(crate) type Machine = matching::Machine<BoardData>;

/// Static description of platform capabilities and early boot policy.
#[derive(Clone, Copy, Debug)]
pub(super) struct PlatformInfo {
    /// Platform requires early MMU, hardware watchdog, and supervisor CPU before console init.
    pub(super) supervised_boot: bool,
    /// Boot CPU is the sole owner of the syscall runtime during EL0 SVC handling.
    pub(super) sole_runtime_owner: bool,
    /// Run the stuck-loop EL0 timeout probe during self-test (`b .`).
    pub(super) probe_el0_timeout: bool,
    /// Route recoverable EL0 faults to the userspace child runner.
    pub(super) route_child_faults: bool,
    /// Platform exposes a polled hardware reset-button observer CPU.
    pub(super) has_button_observer: bool,
    /// Optional automatic warm-reset countdown (seconds) after diagnostics complete.
    pub(super) auto_reset_seconds: Option<u64>,
    /// Contiguous RAM window `(base, size)` used by identity-mapped user runners.
    pub(super) ram_window: Option<(usize, usize)>,
    /// Enable the short heartbeat test option (`rusnux.heartbeat-test=short`).
    pub(super) allow_short_heartbeat: bool,
    /// Expect an external initramfs passed via firmware DT `/chosen`.
    pub(super) load_initrd: bool,
}

const KIND_NONE: u8 = 0;
const KIND_VIRT: u8 = 1;
const KIND_BOARD: u8 = 2;

static PLATFORM_KIND: AtomicU8 = AtomicU8::new(KIND_NONE);
static VIRT_READY: AtomicBool = AtomicBool::new(false);

// Keep the firmware conduit available even if discovery fails before
// board MMIO has been validated. Never guess a conduit for an unknown DT.
static RESET_CONDUIT: AtomicU8 = AtomicU8::new(0);
const SMC: u8 = 1;
const HVC: u8 = 2;

#[inline]
fn clean_for_secondary<T>(val: &T) {
    #[cfg(target_arch = "aarch64")]
    if (sysregs::read_sctlr_el1() & sysregs::sctlr::C) != 0 {
        sysregs::clean_dcache_range(core::ptr::from_ref(val) as usize, core::mem::size_of::<T>());
    }
    #[cfg(not(target_arch = "aarch64"))]
    let _ = val;
}

#[inline]
fn platform_kind() -> u8 {
    PLATFORM_KIND.load(Ordering::Acquire)
}

/// Discovers a supported machine from the firmware FDT.
pub(super) fn discover(tree: &fdt::Fdt<'_>) -> Option<Machine> {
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
pub(super) fn psci_for(machine: &Machine, method: Option<&str>) -> PsciClient {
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
                    .unwrap_or_else(|| PsciClient::new(Conduit::Hvc))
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
                    .unwrap_or_else(|| PsciClient::new(Conduit::Smc))
            }
        }
    }
}

/// Binds the discovered machine, exposing its console and platform hooks.
pub(super) fn bind(machine: &Machine) {
    match machine {
        matching::Machine::Virt { uart, .. } => {
            #[cfg(feature = "mach-qemu-virt")]
            // SAFETY: OF matched an enabled PL011 within the identity window on virt.
            unsafe {
                virt::bind_console(*uart);
            }
            #[cfg(not(feature = "mach-qemu-virt"))]
            let _ = uart;
            VIRT_READY.store(true, Ordering::Release);
            PLATFORM_KIND.store(KIND_VIRT, Ordering::Release);
        }
        matching::Machine::Board(resources) => {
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
    clean_for_secondary(&PLATFORM_KIND);
    clean_for_secondary(&VIRT_READY);
}

/// Initializes the machine's interrupt controller distributor and boot CPU interface.
pub(super) fn init_irq(machine: &Machine) {
    fn init(gic: impl InterruptController) {
        gic.init_distributor();
        gic.init_cpu_interface();
    }
    match machine {
        matching::Machine::Board(_) => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            {
                phone::init_irq();
            }
        }
        matching::Machine::Virt { dist, cpu, v3, .. } => {
            // SAFETY: The enabled GIC node provided both register windows on virt.
            unsafe {
                if *v3 {
                    init(GicV3::new(*dist, *cpu));
                } else {
                    init(GicV2::new(*dist, *cpu));
                }
            }
        }
    }
}

/// Returns whether strict 2 MiB overlap validation applies to `machine`.
pub(super) fn has_strict_mmio(machine: &Machine) -> bool {
    matches!(machine, matching::Machine::Board(_))
}

/// Iterates device MMIO regions described by `machine` prior to `bind()`.
pub(super) fn for_each_machine_mmio(machine: &Machine, mut f: impl FnMut(u64, u64)) {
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
pub(super) fn for_each_machine_buffer(machine: &Machine, mut f: impl FnMut(u64, u64)) {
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
pub(super) fn for_each_mmio(mut f: impl FnMut(usize, usize)) {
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
pub(super) fn for_each_non_cacheable(mut f: impl FnMut(usize, usize)) {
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
pub(super) fn info() -> PlatformInfo {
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
pub(super) fn board_name() -> &'static str {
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

/// Returns the target CPU MPIDRs for early SMP recovery bring-up.
pub(super) fn cpu_mpidrs() -> &'static [u64] {
    match platform_kind() {
        KIND_BOARD => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            {
                phone::cpu_mpidrs()
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            {
                &[]
            }
        }
        KIND_VIRT => {
            #[cfg(feature = "mach-qemu-virt")]
            {
                &virt::cpu_mpidrs()[..2]
            }
            #[cfg(not(feature = "mach-qemu-virt"))]
            {
                &[]
            }
        }
        _ => &[],
    }
}

/// Returns virtual and physical timer PPI INTIDs for the bound platform, if known.
pub(super) fn timer_ppis() -> Option<(u32, u32)> {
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

/// Returns the board's interrupt controller handle as a version-neutral [`crate::watchdog::Gic`].
pub(super) fn irq_controller() -> Option<crate::watchdog::Gic> {
    match platform_kind() {
        KIND_BOARD => {
            #[cfg(feature = "board-sm6125-ginkgo")]
            {
                Some(crate::watchdog::Gic::V3(phone::interrupt_controller()))
            }
            #[cfg(not(feature = "board-sm6125-ginkgo"))]
            {
                None
            }
        }
        KIND_VIRT => {
            #[cfg(feature = "mach-qemu-virt")]
            {
                Some(crate::watchdog::Gic::V2(virt::interrupt_controller()))
            }
            #[cfg(not(feature = "mach-qemu-virt"))]
            {
                None
            }
        }
        _ => None,
    }
}

/// Performs early platform hardware initialization before consoles are enabled.
pub(super) fn early_init() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::early_init();
    }
}

/// Initializes platform console transports.
pub(super) fn init_console(progress: fn()) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::init_console(progress);
        #[cfg(not(feature = "board-sm6125-ginkgo"))]
        let _ = progress;
    }
}

/// Logs early platform device discovery diagnostics.
pub(super) fn report_early_devices(machine: &Machine) {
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
pub(super) unsafe fn init_devices() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        // SAFETY: Caller holds exclusive access to boot-time platform buses.
        unsafe {
            phone::boot::init_devices();
        }
    }
}

/// Notifies the platform layer that the early kernel MMU is now active.
pub(super) fn notify_mmu_enabled() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::mmu_enabled();
    }
}

/// Services the early console transport (lock-free or bounded poll).
pub(super) fn poll_console() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::poll_console();
    }
}

/// Services polled platform I/O during storage reads.
pub(super) fn poll_io() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::boot::poll();
    }
}

/// Checks whether a hardware emergency reset button is pressed.
pub(super) fn reset_requested() -> Option<bool> {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        {
            return phone::boot::reset_requested();
        }
    }
    None
}

/// Reloads the platform hardware watchdog, if present.
pub(super) fn pet_hw_watchdog() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::pet_hw_watchdog();
    }
}

/// Arms the platform hardware watchdog, if present.
pub(super) fn arm_hw_watchdog(bark_secs: u32, bite_secs: u32) {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::arm_hw_watchdog(bark_secs, bite_secs);
        #[cfg(not(feature = "board-sm6125-ginkgo"))]
        let _ = (bark_secs, bite_secs);
    }
}

/// Waits for `ms` milliseconds while keeping console and recovery paths alive.
pub(super) fn wait_ms(ms: u64) {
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
pub(super) fn flush_persistent_logs() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::flush_persistent_logs();
    }
}

/// Triggers an immediate lock-free emergency reset.
pub(super) fn emergency_reset() -> ! {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        phone::emergency_reset();
    }
    #[cfg(feature = "mach-qemu-virt")]
    if platform_kind() == KIND_VIRT {
        virt::emergency_reset();
    }
    let conduit = match RESET_CONDUIT.load(Ordering::Acquire) {
        SMC => Conduit::Smc,
        HVC => Conduit::Hvc,
        _ => rusnux_arch_aarch64::boot::park_cpu(),
    };
    PsciClient::new(conduit).system_reset()
}

/// Probes the platform's root block device, if supported.
///
/// # Safety
/// Must be called once on the boot CPU after IRQ setup.
pub(super) unsafe fn probe_root_device() -> Option<rusnux_drv_storage::SdhciHost> {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        // SAFETY: Caller runs once on boot CPU with exclusive controller access.
        return unsafe { phone::boot::probe_root_device() };
    }
    None
}

/// Reports controller diagnostics after a successful GPT scan.
pub(super) fn report_scan(disk: &rusnux_drv_storage::SdhciHost) {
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
pub(super) fn report_scan_failure(disk: &rusnux_drv_storage::SdhciHost) {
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
pub(super) fn report_storage(disk: &rusnux_drv_storage::SdhciHost) {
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
pub(super) unsafe fn probe_platform() {
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        // SAFETY: Caller runs on boot CPU with mapped platform windows.
        unsafe {
            phone::boot::probe_platform();
        }
    }
}

/// Records the firmware PSCI conduit for emergency reset paths.
pub(super) fn set_reset_client(psci: PsciClient) {
    let conduit = match psci.conduit() {
        Conduit::Smc => SMC,
        Conduit::Hvc => HVC,
    };
    RESET_CONDUIT.store(conduit, Ordering::Release);
    clean_for_secondary(&RESET_CONDUIT);
}

/// Terminal panic handler that attempts lock-free recording before resetting.
#[cold]
pub(super) fn panic_reboot(info: &core::panic::PanicInfo<'_>) -> ! {
    sysregs::disable_all_exceptions();
    // Never invoke a panic payload's Display implementation or block on
    // the console. Only static messages are usable in arbitrary fault context.
    let message = info.message().as_str().unwrap_or("fatal kernel error");
    if platform_kind() == KIND_BOARD {
        #[cfg(feature = "board-sm6125-ginkgo")]
        {
            phone::try_record_panic(message);
            phone::emergency_reset();
        }
    }
    let conduit = match RESET_CONDUIT.load(Ordering::Acquire) {
        SMC => Conduit::Smc,
        HVC => Conduit::Hvc,
        _ => rusnux_arch_aarch64::boot::park_cpu(),
    };
    #[cfg(feature = "mach-qemu-virt")]
    if VIRT_READY.load(Ordering::Acquire) {
        virt::try_record_panic(message);
    }
    #[cfg(not(feature = "mach-qemu-virt"))]
    let _ = message;
    PsciClient::new(conduit).system_reset()
}
