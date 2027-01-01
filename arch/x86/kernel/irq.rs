//! Per-CPU IRQ layer of the x86-64 HAL (Linux `arch/x86/kernel/irq.c`): the
//! scheduler tick, watchdog, and IPI reschedule/stop hooks driven by each CPU's
//! local APIC.
//!
//! The API is that of the ARM64 layer, with the x86-64 [`TrapFrame`] in the
//! hooks. System calls run with interrupts enabled. A tick or IPI that
//! interrupts Ring 0 only leaves a per-CPU mark, and [`run_deferred_tick`]
//! handles it on the way back to Ring 3 so hooks never run under a lock held
//! by interrupted kernel code.
//!
//! Each CPU's APIC timer runs independently in one-shot mode on a fixed TSC
//! grid so idle waits do not drift subsequent ticks.

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use crate::exceptions::{TrapFrame, NO_SYSCALL};
use crate::kernel::apic;
use crate::kernel::smp::{self, MAX_CPUS};
use crate::{irqflags, timer, usermode};

/// A timer interrupt this early still counts as the tick: the APIC timer is only
/// calibrated against the TSC.
const TICK_SLACK_NS: u64 = 100_000;
/// Shorter waits than this are not worth reprogramming the timer for.
const MIN_HALT_US: u64 = 50;

/// Tick period, ticks to wait for and time limit of [`probe`].
const PROBE_TICK_MS: u64 = 2;
const PROBE_TICKS: usize = 3;
const PROBE_TIMEOUT_NS: u64 = 1_000_000_000;

/// Callbacks supplied by the kernel tick and watchdog subsystems.
pub struct IrqHooks {
    /// Returns the active periodic scheduler tick interval, if running.
    pub interval_ms: fn() -> Option<u64>,
    /// Invoked on a periodic scheduler tick or reschedule IPI taken from user mode.
    pub on_preempt_tick: fn(&mut TrapFrame),
    /// Returns whether the watchdog has already recorded an abort reason.
    pub aborted: fn() -> bool,
    /// Clears any recorded watchdog abort reason prior to probing.
    pub clear_abort: fn(),
    /// Records a watchdog timer-storm abort.
    pub timer_storm: fn(),
    /// Evaluates a watchdog tick and returns an abort code.
    pub check_tick: fn(valid: bool, from_user: bool, probing: bool) -> u8,
    /// Handles an abort code other than `abort_none` after EOI.
    pub abort_tick: fn(frame: &mut TrapFrame, reason: u8, probing: bool, from_user: bool),
    /// Watchdog timer re-arm interval in milliseconds.
    pub watchdog_tick_ms: u64,
    /// Abort code representing normal continuation.
    pub abort_none: u8,
    /// Abort code representing a timer storm.
    pub abort_timer_storm: u8,
}

#[repr(align(64))]
struct PerCpuIrq {
    armed: AtomicBool,
    period_ns: AtomicU64,
    next_tick_ns: AtomicU64,
    kernel_tick: AtomicBool,
    kernel_resched: AtomicBool,
    kernel_stop: AtomicBool,
    irq_tick_count: AtomicUsize,
}

impl PerCpuIrq {
    const fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            period_ns: AtomicU64::new(0),
            next_tick_ns: AtomicU64::new(0),
            kernel_tick: AtomicBool::new(false),
            kernel_resched: AtomicBool::new(false),
            kernel_stop: AtomicBool::new(false),
            irq_tick_count: AtomicUsize::new(0),
        }
    }
}

static HOOKS: AtomicPtr<IrqHooks> = AtomicPtr::new(core::ptr::null_mut());
static VERIFIED: AtomicBool = AtomicBool::new(false);
static PER_CPU_IRQ: [PerCpuIrq; MAX_CPUS] = [
    PerCpuIrq::new(),
    PerCpuIrq::new(),
    PerCpuIrq::new(),
    PerCpuIrq::new(),
    PerCpuIrq::new(),
    PerCpuIrq::new(),
    PerCpuIrq::new(),
    PerCpuIrq::new(),
];

#[inline]
fn current_slot() -> &'static PerCpuIrq {
    let cpu = smp::cpu_id();
    &PER_CPU_IRQ[if cpu < MAX_CPUS { cpu } else { 0 }]
}

/// Installs the immutable IRQ tick and watchdog hook table.
pub fn register_hooks(hooks: &'static IrqHooks) {
    HOOKS.store(core::ptr::from_ref(hooks).cast_mut(), Ordering::Release);
}

#[inline]
fn hooks() -> Option<&'static IrqHooks> {
    let ptr = HOOKS.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `register_hooks` accepts only `'static` immutable `IrqHooks` tables.
        Some(unsafe { &*ptr })
    }
}

/// Checks that ticks arrive while the kernel idles in waits shorter than the
/// period, and no faster than the period. The timer is left stopped.
///
/// Must be called after the APIC timer is calibrated and before user code runs.
pub fn probe() -> bool {
    let elapsed = |since: u64| timer::uptime_ns().saturating_sub(since);
    let start = timer::uptime_ns();
    let mut ok = start_periodic(PROBE_TICK_MS);
    while ok && irq_tick_count() < PROBE_TICKS {
        ok = elapsed(start) < PROBE_TIMEOUT_NS;
        idle_us(PROBE_TICK_MS * 1_000 / 4);
    }
    let least = PROBE_TICKS as u64 * PROBE_TICK_MS * 1_000_000 - TICK_SLACK_NS;
    ok = ok && elapsed(start) >= least;
    stop_timer();
    VERIFIED.store(ok, Ordering::Release);
    ok
}

/// Returns `true` if [`probe`] succeeded.
pub fn verified() -> bool {
    VERIFIED.load(Ordering::Acquire)
}

/// When the tick after `now` is due, if the one due at `next` has come. Ticks
/// missed in between are skipped.
const fn next_tick(next: u64, now: u64, period: u64) -> Option<u64> {
    let now = now.saturating_add(TICK_SLACK_NS);
    if now < next || period == 0 {
        return None;
    }
    Some(next.saturating_add(((now - next) / period + 1).saturating_mul(period)))
}

/// Sets the calling CPU's APIC timer for its next scheduled tick.
fn program_tick(slot: &PerCpuIrq, now: u64) -> bool {
    let left = slot.next_tick_ns.load(Ordering::Acquire).saturating_sub(now);
    apic::arm_oneshot(left.div_ceil(1_000))
}

fn arm(slot: &PerCpuIrq, ms: u64) -> bool {
    let period = ms.saturating_mul(1_000_000);
    let now = timer::uptime_ns();
    slot.next_tick_ns
        .store(now.saturating_add(period), Ordering::Release);
    if !program_tick(slot, now) {
        stop_timer();
        return false;
    }
    slot.period_ns.store(period, Ordering::Release);
    slot.kernel_tick.store(false, Ordering::Release);
    slot.armed.store(true, Ordering::Release);
    true
}

/// Arms the watchdog timer tick with period `ms` on the calling CPU.
pub fn start_watchdog(ms: u64) -> bool {
    let slot = current_slot();
    slot.irq_tick_count.store(0, Ordering::Release);
    arm(slot, ms)
}

/// Arms the periodic scheduler tick with period `interval` ms on the calling CPU.
pub fn start_periodic(interval: u64) -> bool {
    let slot = current_slot();
    slot.irq_tick_count.store(0, Ordering::Release);
    arm(slot, interval)
}

/// Stops the calling CPU's local APIC timer. A tick already pending is ignored.
pub fn stop_timer() {
    current_slot().armed.store(false, Ordering::Release);
    apic::stop_timer();
}

/// Returns the number of timer ticks handled on the calling CPU since the last start.
pub fn irq_tick_count() -> usize {
    current_slot().irq_tick_count.load(Ordering::Acquire)
}

/// Clears any deferred tick/IPI flags on the calling CPU prior to entering Ring 3.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
pub(crate) fn clear_deferred_on_current_cpu() {
    let slot = current_slot();
    slot.kernel_tick.store(false, Ordering::Release);
    slot.kernel_resched.store(false, Ordering::Release);
    slot.kernel_stop.store(false, Ordering::Release);
}

/// Waits in the kernel for at most about `us` microseconds. Halts the CPU with
/// interrupts enabled so local timer ticks and cross-CPU IPIs wake it promptly.
pub fn idle_us(us: u64) {
    let slot = current_slot();
    let flags = irqflags::disable_irq();
    let armed = slot.armed.load(Ordering::Acquire);
    if us >= MIN_HALT_US && armed {
        let tick = slot.next_tick_ns.load(Ordering::Acquire);
        let end = timer::uptime_ns().saturating_add(us.saturating_mul(1_000));
        if tick <= end || apic::arm_oneshot(us) {
            // No task ran during the wait, so none is charged for a tick in it.
            let had_tick = slot.kernel_tick.load(Ordering::Acquire);
            irqflags::safe_halt();
            slot.kernel_tick.store(had_tick, Ordering::Release);
            irqflags::restore(flags);
            return;
        }
    } else if us >= MIN_HALT_US && !armed && apic::arm_oneshot(us) {
        // Periodic timer is off (e.g. secondary CPU idling in `secondary_sched_loop`):
        // sleep in `hlt` until either `us` expires or an IPI wakes us immediately.
        irqflags::safe_halt();
        apic::stop_timer();
        irqflags::restore(flags);
        return;
    }
    irqflags::restore(flags);
    timer::delay_us(us);
}

/// Timer interrupt handler, called by the entry code after EOI.
pub fn on_irq(frame: &mut TrapFrame) {
    smp::record_irq_on_current_cpu();
    let slot = current_slot();
    // Left pending by a stopped timer or an unarmed idle_us wakeup.
    if !slot.armed.load(Ordering::Acquire) {
        return;
    }
    let now = timer::uptime_ns();
    let next = next_tick(
        slot.next_tick_ns.load(Ordering::Acquire),
        now,
        slot.period_ns.load(Ordering::Acquire),
    );
    if let Some(next) = next {
        slot.next_tick_ns.store(next, Ordering::Release);
    }
    // Cannot fail on hardware: `arm` succeeded, and at least the slack is left.
    program_tick(slot, now);
    if next.is_none() {
        // The end of an idle wait.
        return;
    }
    slot.irq_tick_count.fetch_add(1, Ordering::Relaxed);
    smp::record_tick_on_current_cpu();
    if frame.cs & 3 == 0 {
        slot.kernel_tick.store(true, Ordering::Release);
        return;
    }
    handle_tick(slot, frame);
}

/// Reschedule IPI handler, called by entry code after EOI.
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
))]
pub(crate) fn on_resched_ipi(frame: &mut TrapFrame) {
    let slot = current_slot();
    if frame.cs & 3 == 0 {
        if usermode::is_user_mode_active() {
            slot.kernel_resched.store(true, Ordering::Release);
        }
        return;
    }
    if usermode::is_user_mode_active() {
        if let Some(h) = hooks() {
            (h.on_preempt_tick)(frame);
        }
    }
}

/// Stop IPI handler, called by entry code after EOI.
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
))]
pub(crate) fn on_stop_ipi(frame: &mut TrapFrame) {
    let slot = current_slot();
    if frame.cs & 3 == 0 {
        if usermode::is_user_mode_active() {
            slot.kernel_stop.store(true, Ordering::Release);
        }
        return;
    }
    if usermode::is_user_mode_active() {
        // SAFETY: EOI has already been sent and Ring-3 entry is active on this CPU.
        unsafe { usermode::exit_user_mode(0) };
    }
}

/// Handles a tick or IPI that arrived during a system call about to return to
/// `frame`, as if it had interrupted the user code there.
///
/// Must be called with interrupts disabled and no locks held.
pub fn run_deferred_tick(frame: &mut TrapFrame) {
    let slot = current_slot();
    if slot.kernel_stop.swap(false, Ordering::AcqRel) && usermode::is_user_mode_active() {
        // SAFETY: Syscall released all locks and Ring-3 entry is active on this CPU.
        unsafe { usermode::exit_user_mode(0) };
    }
    let had_tick = slot.kernel_tick.swap(false, Ordering::AcqRel);
    let had_resched = slot.kernel_resched.swap(false, Ordering::AcqRel);
    if had_tick && slot.armed.load(Ordering::Acquire) {
        frame.orig_rax = NO_SYSCALL;
        frame.trap_nr = apic::LOCAL_TIMER_VECTOR.into();
        handle_tick(slot, frame);
    } else if had_resched && usermode::is_user_mode_active() {
        frame.orig_rax = NO_SYSCALL;
        frame.trap_nr = apic::IPI_RESCHEDULE_VECTOR.into();
        if let Some(h) = hooks() {
            (h.on_preempt_tick)(frame);
        }
    }
}

fn handle_tick(slot: &PerCpuIrq, frame: &mut TrapFrame) {
    let Some(h) = hooks() else { return };
    let from_user = usermode::is_user_mode_active();
    if (h.interval_ms)().is_some() {
        if from_user {
            (h.on_preempt_tick)(frame);
        }
        return;
    }
    let mut reason = (h.check_tick)(true, from_user, false);
    if reason == h.abort_none && !arm(slot, h.watchdog_tick_ms) {
        reason = h.abort_timer_storm;
    }
    if reason != h.abort_none {
        stop_timer();
        (h.abort_tick)(frame, reason, false, from_user);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    static INTERVAL: AtomicU64 = AtomicU64::new(0);
    static PREEMPTS: AtomicUsize = AtomicUsize::new(0);
    static CHECKS: AtomicUsize = AtomicUsize::new(0);
    static ABORTED_WITH: AtomicUsize = AtomicUsize::new(0);

    fn interval_ms() -> Option<u64> {
        Some(INTERVAL.load(Ordering::Relaxed)).filter(|&ms| ms != 0)
    }
    fn on_preempt_tick(_: &mut TrapFrame) {
        PREEMPTS.fetch_add(1, Ordering::Relaxed);
    }
    fn aborted() -> bool {
        false
    }
    fn nothing() {}
    fn check_tick(_: bool, _: bool, _: bool) -> u8 {
        CHECKS.fetch_add(1, Ordering::Relaxed);
        0
    }
    fn abort_tick(_: &mut TrapFrame, reason: u8, _: bool, _: bool) {
        ABORTED_WITH.store(reason.into(), Ordering::Relaxed);
    }

    static TEST_HOOKS: IrqHooks = IrqHooks {
        interval_ms,
        on_preempt_tick,
        aborted,
        clear_abort: nothing,
        timer_storm: nothing,
        check_tick,
        abort_tick,
        watchdog_tick_ms: 250,
        abort_none: 0,
        abort_timer_storm: 5,
    };

    /// Ticks seen over `total` ns by a loop that waits in steps of `wait` ns and
    /// gets each timer interrupt `late` ns after it is due.
    fn ticks_while_idle(period: u64, wait: u64, late: u64, total: u64) -> Vec<u64> {
        let (mut now, mut next, mut ticks) = (0, period, Vec::new());
        while now < total {
            now = next.min(now + wait) + late;
            if let Some(after) = next_tick(next, now, period) {
                assert!(after > now + TICK_SLACK_NS);
                ticks.push(next);
                next = after;
            }
        }
        ticks
    }

    #[test]
    fn idle_waits_do_not_move_the_tick() {
        const MS: u64 = 1_000_000;
        let expected: Vec<u64> = (1..=100).map(|n| n * 10 * MS).collect();
        for (wait, late) in [
            (MS, 0),
            (MS / 2, 0),
            (7 * MS, 0),
            (50 * MS, 0),
            (MS, 30_000),
        ] {
            let ticks = ticks_while_idle(10 * MS, wait, late, 1_000 * MS);
            assert_eq!(ticks, expected, "wait={wait} late={late}");
        }
    }

    #[test]
    fn next_tick_stays_on_the_grid() {
        const P: u64 = 10_000_000;
        assert_eq!(next_tick(P, 0, P), None);
        assert_eq!(next_tick(P, P - TICK_SLACK_NS - 1, P), None);
        // Early by the slack, exact and late.
        assert_eq!(next_tick(P, P - TICK_SLACK_NS, P), Some(2 * P));
        assert_eq!(next_tick(P, P, P), Some(2 * P));
        assert_eq!(next_tick(P, P + P / 2, P), Some(2 * P));
        // Missed ticks, and one about to come.
        assert_eq!(next_tick(P, 5 * P + 1, P), Some(6 * P));
        assert_eq!(next_tick(P, 2 * P - 1, P), Some(3 * P));
        assert_eq!(next_tick(P, P, 0), None);
    }

    // One test: exercises CPU 0's per-CPU IRQ slot.
    #[test]
    fn dispatch_by_mode() {
        let checks = || CHECKS.load(Ordering::Relaxed);
        let slot = current_slot();
        register_hooks(&TEST_HOOKS);
        assert!(!probe());
        assert!(!verified());
        assert!(!start_periodic(10));
        assert!(!start_watchdog(250));
        let mut frame = TrapFrame::empty_user();
        let mut kernel_frame = TrapFrame::empty_user();
        kernel_frame.cs = 8;

        // A tick left over from a stopped timer does nothing.
        on_irq(&mut frame);
        assert_eq!(irq_tick_count(), 0);
        assert_eq!(checks(), 0);

        // Scheduler mode: no watchdog check, and no preemption without a process.
        INTERVAL.store(10, Ordering::Relaxed);
        slot.armed.store(true, Ordering::Release);
        slot.period_ns.store(10_000_000, Ordering::Release);
        let due = || slot.next_tick_ns.store(0, Ordering::Release);
        due();
        on_irq(&mut frame);
        assert_eq!(irq_tick_count(), 1);
        // The next one is not due yet: this ends an idle wait.
        on_irq(&mut frame);
        assert_eq!(irq_tick_count(), 1);
        assert_eq!(PREEMPTS.load(Ordering::Relaxed), 0);
        assert_eq!(checks(), 0);

        // Watchdog mode: a re-arm that fails (host) aborts as a storm.
        INTERVAL.store(0, Ordering::Relaxed);
        due();
        on_irq(&mut frame);
        assert_eq!(checks(), 1);
        assert_eq!(ABORTED_WITH.load(Ordering::Relaxed), 5);
        on_irq(&mut frame);
        assert_eq!(irq_tick_count(), 2);

        // Without a tick in the kernel, a system call returns as it is.
        slot.armed.store(true, Ordering::Release);
        frame.orig_rax = 39;
        run_deferred_tick(&mut frame);
        assert_eq!((frame.orig_rax, checks()), (39, 1));

        // With one, the tick is handled then, and only once.
        due();
        on_irq(&mut kernel_frame);
        assert_eq!((irq_tick_count(), checks()), (3, 1));
        run_deferred_tick(&mut frame);
        assert_eq!((frame.orig_rax, checks()), (NO_SYSCALL, 2));
        slot.armed.store(true, Ordering::Release);
        run_deferred_tick(&mut frame);
        assert_eq!(checks(), 2);

        // A timer stopped in between cancels it.
        due();
        on_irq(&mut kernel_frame);
        stop_timer();
        run_deferred_tick(&mut frame);
        assert_eq!(checks(), 2);

        // Reschedule/stop IPIs while inactive are safe no-ops.
        on_resched_ipi(&mut kernel_frame);
        on_resched_ipi(&mut frame);
        on_stop_ipi(&mut kernel_frame);
        on_stop_ipi(&mut frame);
    }
}
