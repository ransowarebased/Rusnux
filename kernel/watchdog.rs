//! Boot CPU progress monitoring and bounded supervision of the first EL0 process.
//! The secondary CPU can trigger a reset even if primary IRQs or locks are stuck.

use crate::{irq, platform, reboot};
use core::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use rusnux_arch_aarch64::{
    boot::park_cpu,
    exceptions::TrapFrame,
    irqflags,
    psci::PsciClient,
    smp::{self, mpidr_affinity_key, BootSignal, SmpReport},
    sysreg, timer, usermode,
};

pub(super) const TIMEOUT_MS: u64 = 3_000;
const NO_CPU: usize = usize::MAX;
static TIME_CPU: AtomicUsize = AtomicUsize::new(NO_CPU);
static KEY_CPU: AtomicUsize = AtomicUsize::new(NO_CPU);

static PRIMARY: BootSignal = BootSignal::new();
static SUPERVISOR: BootSignal = BootSignal::new();

fn worker(cpu: usize, _: u64) -> ! {
    if cpu == TIME_CPU.load(Ordering::Acquire) {
        // Neither timer interrupts nor button polls can feed PRIMARY.
        let timeout = timer::us_to_ticks(TIMEOUT_MS * 1000);
        loop {
            let last = PRIMARY.sample();
            let now = timer::ticks();
            if now.saturating_sub(last) >= timeout {
                // Do not touch the primary's stack, console or runtime.
                reboot::emergency_restart();
            }
            SUPERVISOR.publish(now);
            timer::delay_ms(10);
        }
    }
    if cpu == KEY_CPU.load(Ordering::Acquire) {
        reboot::monitor_buttons();
    }
    park_cpu()
}

/// Establish a first heartbeat before CPU_ON so startup is covered too.
pub(super) fn start(psci: &PsciClient, boot: u64) -> SmpReport {
    let has_buttons = platform::info().has_button_observer;
    let cpus = platform::cpu_mpidrs();
    let mut ids = cpus
        .iter()
        .take(smp::MAX_CPUS)
        .enumerate()
        .filter(|(_, id)| mpidr_affinity_key(**id) != mpidr_affinity_key(boot))
        .map(|(i, _)| i);
    TIME_CPU.store(ids.next().unwrap_or(NO_CPU), Ordering::Release);
    if has_buttons {
        KEY_CPU.store(ids.next().unwrap_or(NO_CPU), Ordering::Release);
    }
    PRIMARY.publish(timer::ticks());
    smp::set_secondary_vbar(sysreg::read_vbar_el1());
    smp::register_secondary_entry(worker);
    smp::bring_up_secondaries(psci, boot, cpus, 20_000, timer::delay_us)
}

pub(super) fn ready() -> bool {
    SUPERVISOR.advancing()
}

pub(super) fn guards_live() -> bool {
    ready() && reboot::buttons_ready()
}

/// Called only by the boot CPU, after real forward progress. Check both
/// timestamps before replacing the previous one, so late work cannot hide
/// a missed deadline or keep feeding hardware after supervisor failure.
pub(super) fn heartbeat() {
    let supervisor = SUPERVISOR.sample();
    let previous = PRIMARY.load();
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
    platform::pet_hw_watchdog();
}

/// Hard cap on EL0 syscalls during early bring-up so a busy loop always unwinds cleanly.
const MAX_EL0_SYSCALLS: usize = 512;
/// Periodic timer watchdog tick interval (250 ms).
pub(super) const WATCHDOG_TICK_MS: u64 = 250;
/// Abort reasons recorded before unwinding EL0 back to EL1.
pub(super) const ABORT_NONE: u8 = 0;
pub(super) const ABORT_SYNC_FAULT: u8 = 1;
pub(super) const ABORT_SYSCALL_CAP: u8 = 2;
pub(super) const ABORT_TIMER_TIMEOUT: u8 = 3;
pub(super) const ABORT_TIMER_STORM: u8 = 5;
pub(super) const ABORT_GUARD_UNAVAILABLE: u8 = 6;

static EL0_DEADLINE_TICKS: AtomicU64 = AtomicU64::new(0);
static EL0_SYSCALL_COUNT: AtomicUsize = AtomicUsize::new(0);
static EL0_ABORT_REASON: AtomicU8 = AtomicU8::new(ABORT_NONE);

pub(super) fn clear_abort() {
    EL0_ABORT_REASON.store(ABORT_NONE, Ordering::Release);
}

pub(super) fn aborted() -> bool {
    EL0_ABORT_REASON.load(Ordering::Acquire) != ABORT_NONE
}

pub(super) fn timer_storm() {
    EL0_ABORT_REASON.store(ABORT_TIMER_STORM, Ordering::Release);
}

pub(super) fn reset_deadline() {
    EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    clear_abort();
}

pub(super) fn begin_el0_watchdog(timeout_ms: u64) -> bool {
    if !irq::verified() {
        return false;
    }
    EL0_SYSCALL_COUNT.store(0, Ordering::Release);
    crate::process::clear_timeout_frame();
    EL0_ABORT_REASON.store(ABORT_NONE, Ordering::Release);
    if !irq::start_watchdog(WATCHDOG_TICK_MS) {
        return false;
    }
    let deadline = timer::ticks().saturating_add(timer::us_to_ticks(timeout_ms * 1000));
    EL0_DEADLINE_TICKS.store(deadline, Ordering::Release);
    true
}

pub(super) fn end_el0_watchdog() -> u8 {
    irq::stop_timer();
    EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    EL0_ABORT_REASON.load(Ordering::Acquire)
}

pub(super) fn abort_reason_str(reason: u8) -> &'static str {
    match reason {
        ABORT_NONE => "none",
        ABORT_SYNC_FAULT => "sync_fault",
        ABORT_SYSCALL_CAP => "syscall_cap",
        ABORT_TIMER_TIMEOUT => "timer_timeout",
        ABORT_TIMER_STORM => "timer_storm",
        ABORT_GUARD_UNAVAILABLE => "guard_unavailable",
        _ => "unknown",
    }
}

/// Decide whether to abort before the next timer re-arm.
pub(super) fn check_tick(valid: bool, from_user: bool, probing: bool) -> u8 {
    let deadline = EL0_DEADLINE_TICKS.load(Ordering::Acquire);
    let expired = !probing && (deadline == 0 || timer::ticks() >= deadline);
    if !valid || (!probing && !from_user) {
        ABORT_TIMER_STORM
    } else if expired {
        ABORT_TIMER_TIMEOUT
    } else {
        ABORT_NONE
    }
}

/// Called only after the interrupt has been acknowledged and EOI completed.
pub(super) fn abort_tick(frame: &mut TrapFrame, reason: u8, probing: bool, from_user: bool) {
    EL0_ABORT_REASON.store(reason, Ordering::Release);
    if probing {
        frame.spsr |= irqflags::daif::I;
    }
    if from_user {
        crate::process::save_timeout_frame(frame);
        // SAFETY: Lower EL vector only, EOI complete, no locks held.
        unsafe {
            usermode::exit_user_mode(if reason == ABORT_TIMER_TIMEOUT {
                -3
            } else {
                -4
            })
        };
    }
}

pub(super) fn sync_fault() {
    EL0_ABORT_REASON.store(ABORT_SYNC_FAULT, Ordering::Release);
}

pub(super) fn before_syscall() -> usize {
    let idx = EL0_SYSCALL_COUNT.fetch_add(1, Ordering::Relaxed);
    let el0_dl = EL0_DEADLINE_TICKS.load(Ordering::Acquire);
    if el0_dl != 0 && timer::ticks() >= el0_dl {
        EL0_ABORT_REASON.store(ABORT_TIMER_TIMEOUT, Ordering::Release);
        // SAFETY: No locks held here; unwinds EL0 back to the init process caller.
        unsafe { usermode::exit_user_mode(-3) };
    }
    if idx >= MAX_EL0_SYSCALLS {
        EL0_ABORT_REASON.store(ABORT_SYSCALL_CAP, Ordering::Release);
        // SAFETY: No locks held here; unwinds EL0 back to the init process caller.
        unsafe { usermode::exit_user_mode(-2) };
    }
    idx
}
