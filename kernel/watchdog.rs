//! Boot CPU progress monitoring and bounded supervision of the first EL0 process.
//! The secondary CPU can trigger a reset even if primary IRQs or locks are stuck.

use crate::{platform_ops, reboot, task, tick};
use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use rusnux_arch_aarch64::{
    boot::park_cpu,
    exceptions::TrapFrame,
    irq::{self, IrqHooks},
    irqflags,
    psci::PsciClient,
    smp::{self, mpidr_affinity_key, BootSignal, SmpReport},
    sysreg, timer, usermode,
};

/// Timeout frame capture hooks registered by the EL0 process runner.
pub struct TimeoutFrameHooks {
    /// Captures the preempted EL0 trap frame on watchdog timeout or storm abort.
    pub save: fn(&TrapFrame),
    /// Clears any previously captured timeout trap frame.
    pub clear: fn(),
}

static FRAME_HOOKS: AtomicPtr<TimeoutFrameHooks> = AtomicPtr::new(core::ptr::null_mut());

/// Installs the immutable EL0 timeout-frame capture hooks.
pub fn register_timeout_frame_hooks(hooks: &'static TimeoutFrameHooks) {
    FRAME_HOOKS.store(core::ptr::from_ref(hooks).cast_mut(), Ordering::Release);
}

#[inline]
fn frame_hooks() -> Option<&'static TimeoutFrameHooks> {
    let ptr = FRAME_HOOKS.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `register_timeout_frame_hooks` accepts only `'static` immutable hooks.
        Some(unsafe { &*ptr })
    }
}

static IRQ_HOOKS: IrqHooks = IrqHooks {
    interval_ms: tick::interval_ms,
    on_preempt_tick: task::on_timer_tick,
    aborted,
    clear_abort,
    timer_storm,
    check_tick,
    abort_tick,
    watchdog_tick_ms: WATCHDOG_TICK_MS,
    abort_none: ABORT_NONE,
    abort_timer_storm: ABORT_TIMER_STORM,
};

/// Installs watchdog and tick callbacks into `rusnux_arch_aarch64::irq`.
pub fn install_irq_hooks() {
    irq::register_hooks(&IRQ_HOOKS);
}

/// Primary watchdog heartbeat timeout in milliseconds.
pub const TIMEOUT_MS: u64 = 3_000;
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
pub fn start(psci: &PsciClient, boot: u64) -> SmpReport {
    install_irq_hooks();
    let has_buttons = platform_ops::info().has_button_observer;
    let cpus = platform_ops::cpu_mpidrs();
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

/// Returns `true` when the supervisor CPU heartbeat is advancing.
pub fn ready() -> bool {
    SUPERVISOR.advancing()
}

/// Returns `true` when both the supervisor CPU and button observer CPU are live.
pub fn guards_live() -> bool {
    ready() && reboot::buttons_ready()
}

/// Called only by the boot CPU, after real forward progress.
pub fn heartbeat() {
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

/// Records forward progress on the boot CPU and reloads any hardware watchdog.
pub fn progress() {
    if TIME_CPU.load(Ordering::Acquire) == NO_CPU {
        return;
    }
    heartbeat();
    platform_ops::pet_hw_watchdog();
}

/// Hard cap on EL0 syscalls during early bring-up so a busy loop always unwinds cleanly.
const MAX_EL0_SYSCALLS: usize = 512;
/// Periodic timer watchdog tick interval (250 ms).
pub const WATCHDOG_TICK_MS: u64 = 250;
/// No abort occurred.
pub const ABORT_NONE: u8 = 0;
/// EL0 triggered a synchronous fault.
pub const ABORT_SYNC_FAULT: u8 = 1;
/// EL0 exceeded the bring-up syscall cap.
pub const ABORT_SYSCALL_CAP: u8 = 2;
/// EL0 exceeded its watchdog deadline.
pub const ABORT_TIMER_TIMEOUT: u8 = 3;
/// Unexpected/unowned timer IRQ storm detected.
pub const ABORT_TIMER_STORM: u8 = 5;
/// Supervisor, buttons, or timer route were unavailable.
pub const ABORT_GUARD_UNAVAILABLE: u8 = 6;

static EL0_DEADLINE_TICKS: AtomicU64 = AtomicU64::new(0);
static EL0_SYSCALL_COUNT: AtomicUsize = AtomicUsize::new(0);
static EL0_ABORT_REASON: AtomicU8 = AtomicU8::new(ABORT_NONE);

/// Clears any recorded abort reason.
pub fn clear_abort() {
    EL0_ABORT_REASON.store(ABORT_NONE, Ordering::Release);
}

/// Returns `true` if a watchdog abort reason is currently recorded.
pub fn aborted() -> bool {
    EL0_ABORT_REASON.load(Ordering::Acquire) != ABORT_NONE
}

/// Records a timer-storm abort reason.
pub fn timer_storm() {
    EL0_ABORT_REASON.store(ABORT_TIMER_STORM, Ordering::Release);
}

/// Clears any active EL0 watchdog deadline and abort reason.
pub fn reset_deadline() {
    EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    clear_abort();
}

/// Arms the EL0 watchdog deadline and timer route for `timeout_ms`.
pub fn begin_el0_watchdog(timeout_ms: u64) -> bool {
    install_irq_hooks();
    if !irq::verified() {
        return false;
    }
    EL0_SYSCALL_COUNT.store(0, Ordering::Release);
    if let Some(h) = frame_hooks() {
        (h.clear)();
    }
    EL0_ABORT_REASON.store(ABORT_NONE, Ordering::Release);
    if !irq::start_watchdog(WATCHDOG_TICK_MS) {
        return false;
    }
    let deadline = timer::ticks().saturating_add(timer::us_to_ticks(timeout_ms * 1000));
    EL0_DEADLINE_TICKS.store(deadline, Ordering::Release);
    true
}

/// Stops the EL0 watchdog timer and returns any recorded abort reason.
pub fn end_el0_watchdog() -> u8 {
    irq::stop_timer();
    EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    EL0_ABORT_REASON.load(Ordering::Acquire)
}

/// Formats an abort reason code as a short label.
pub fn abort_reason_str(reason: u8) -> &'static str {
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
pub fn check_tick(valid: bool, from_user: bool, probing: bool) -> u8 {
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
pub fn abort_tick(frame: &mut TrapFrame, reason: u8, probing: bool, from_user: bool) {
    EL0_ABORT_REASON.store(reason, Ordering::Release);
    if probing {
        frame.spsr |= irqflags::daif::I;
    }
    if from_user {
        if let Some(h) = frame_hooks() {
            (h.save)(frame);
        }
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

/// Records a synchronous EL0 fault abort reason.
pub fn sync_fault() {
    EL0_ABORT_REASON.store(ABORT_SYNC_FAULT, Ordering::Release);
}

/// Enforces the EL0 deadline and syscall cap before dispatching a syscall.
pub fn before_syscall() -> usize {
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
