//! Progress watchdog and emergency keys. Started before the boot CPU enables
//! caches. Neither worker needs a GIC, kernel lock, allocator or EL0 progress.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rusnux_arch_aarch64::{
    boot::park_cpu,
    psci::PsciClient,
    smp::{self, mpidr_affinity_key, SmpReport},
    sysregs, timer,
};
use rusnux_kernel_core::{log_info, log_warn};

use crate::{board, platform, virt};

const TIMEOUT_MS: u64 = 3_000;
const NO_CPU: usize = usize::MAX;
static TIME_CPU: AtomicUsize = AtomicUsize::new(NO_CPU);
static KEY_CPU: AtomicUsize = AtomicUsize::new(NO_CPU);

// Only one writer per line. The primary switches to cached memory after
// CPU_ON. Workers stay uncached even if the primary damages its page tables.
#[repr(align(128))]
struct Signal(AtomicU64);

impl Signal {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    fn publish(&self, value: u64) {
        self.0.store(value, Ordering::Release);
        if sysregs::read_sctlr_el1() & sysregs::sctlr::C != 0 {
            sysregs::clean_dcache_range(core::ptr::from_ref(self) as usize, size_of::<Self>());
        } else {
            sysregs::dsb_sy();
        }
    }

    fn sample(&self) -> u64 {
        if sysregs::read_sctlr_el1() & sysregs::sctlr::C != 0 {
            sysregs::clean_inv_dcache_range(core::ptr::from_ref(self) as usize, size_of::<Self>());
        }
        self.0.load(Ordering::Acquire)
    }
}

static PRIMARY: Signal = Signal::new();
static SUPERVISOR: Signal = Signal::new();
static KEYS_ENABLED: Signal = Signal::new();
static KEYS_READY: Signal = Signal::new();

fn worker(cpu: usize, _: u64) -> ! {
    if cpu == TIME_CPU.load(Ordering::Acquire) {
        // Neither timer interrupts nor button polls can feed PRIMARY.
        let timeout = timer::us_to_ticks(TIMEOUT_MS * 1000);
        loop {
            let last = PRIMARY.sample();
            let now = timer::ticks();
            if now.saturating_sub(last) >= timeout {
                // Do not touch the primary's stack, console or runtime.
                if platform::on_phone() {
                    board::emergency_reset();
                }
                virt::emergency_reset();
            }
            SUPERVISOR.publish(now);
            timer::delay_ms(10);
        }
    }
    if cpu == KEY_CPU.load(Ordering::Acquire) {
        while KEYS_ENABLED.0.load(Ordering::Acquire) == 0 {
            core::hint::spin_loop();
        }
        loop {
            if let Some(pressed) = board::boot::reset_requested() {
                if pressed {
                    board::emergency_reset();
                }
                KEYS_READY.publish(timer::ticks());
            }
            timer::delay_ms(25);
        }
    }
    park_cpu()
}

/// Establish a first heartbeat before CPU_ON so startup is covered too.
pub(super) fn start(psci: &PsciClient, boot: u64) -> SmpReport {
    let phone = platform::on_phone();
    let cpus = if phone {
        board::cpu_mpidrs()
    } else {
        &virt::cpu_mpidrs()[..2]
    };
    let mut ids = cpus
        .iter()
        .take(smp::MAX_CPUS)
        .enumerate()
        .filter(|(_, id)| mpidr_affinity_key(**id) != mpidr_affinity_key(boot))
        .map(|(i, _)| i);
    TIME_CPU.store(ids.next().unwrap_or(NO_CPU), Ordering::Release);
    if phone {
        KEY_CPU.store(ids.next().unwrap_or(NO_CPU), Ordering::Release);
    }
    PRIMARY.publish(timer::ticks());
    smp::set_secondary_vbar(sysregs::read_vbar_el1());
    smp::register_secondary_entry(worker);
    smp::bring_up_secondaries(psci, boot, cpus, 20_000, timer::delay_us)
}

fn advancing(signal: &Signal) -> bool {
    let first = signal.sample();
    let start = timer::ticks();
    let limit = timer::us_to_ticks(150_000);
    for _ in 0..1_000_000 {
        if signal.sample() > first {
            return true;
        }
        if timer::ticks().wrapping_sub(start) >= limit {
            break;
        }
    }
    false
}

pub(super) fn ready() -> bool {
    advancing(&SUPERVISOR)
}

pub(super) fn guards_live() -> bool {
    ready() && advancing(&KEYS_READY)
}

pub(super) fn enable_buttons() -> bool {
    KEYS_ENABLED.publish(1);
    advancing(&KEYS_READY)
}

/// Called only by the boot CPU, after real forward progress. Check both
/// timestamps before replacing the previous one, so late work cannot hide
/// a missed deadline or keep feeding hardware after supervisor failure.
fn heartbeat() {
    let supervisor = SUPERVISOR.sample();
    let previous = PRIMARY.0.load(Ordering::Acquire);
    let now = timer::ticks();
    let limit = timer::us_to_ticks(TIMEOUT_MS * 1000);
    if supervisor == 0 || now.saturating_sub(supervisor) >= limit {
        panic!("watchdog supervisor stopped");
    }
    if now.saturating_sub(previous) >= limit {
        panic!("missed primary heartbeat");
    }
    PRIMARY.publish(now);
}

pub(super) fn progress() {
    if TIME_CPU.load(Ordering::Acquire) == NO_CPU {
        return;
    }
    heartbeat();
    if platform::on_phone() {
        board::pet_hw_watchdog();
    }
}

/// Keep the software watchdog alive without reloading the hardware under test.
pub(super) fn test_hardware() -> ! {
    log_info!("recovery", "WDT test: bite 3s, PSCI fallback 6s");
    board::arm_hw_watchdog(2, 3);
    for _ in 0..6 {
        heartbeat();
        board::boot::wait_ms(1000);
    }
    log_warn!("recovery", "WDT did not reset, using PSCI");
    board::emergency_reset();
}

/// Verify sustained progress after the boot CPU has enabled its cache,
/// then deliberately stop the heartbeat to exercise the same supervisor.
pub(super) fn test_heartbeat(seconds: u64) -> ! {
    for elapsed in 0..seconds {
        progress();
        if platform::on_phone() {
            log_info!("recovery", "heartbeat {}/{}s", elapsed, seconds);
            board::boot::wait_ms(1000);
        } else {
            timer::delay_ms(1000);
        }
    }
    log_info!("recovery", "heartbeat healthy for {}s", seconds);
    test_reset()
}

/// Test with IRQs masked and no boot CPU services. Keep a bounded PSCI
/// fallback in case firmware refuses a reset originating from a secondary.
pub(super) fn test_reset() -> ! {
    sysregs::disable_all_exceptions();
    log_info!(
        "recovery",
        "reset test: primary stopped, IRQ masked, heartbeat timeout 3s"
    );
    progress();
    timer::delay_ms(TIMEOUT_MS + 2_000);
    log_warn!("recovery", "FAILED secondary reset, primary fallback");
    if platform::on_phone() {
        board::emergency_reset();
    }
    virt::emergency_reset();
}
