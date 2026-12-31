//! IRQ layer of the x86-64 HAL (Linux `arch/x86/kernel/irq.c`): the scheduler
//! tick and watchdog, both driven by the local APIC timer.
//!
//! The API is that of the ARM64 layer, with the x86-64 [`TrapFrame`] in the
//! hooks. System calls run with interrupts enabled. A tick that interrupts one
//! only leaves a mark, and [`run_deferred_tick`] handles it on the way back to
//! ring 3, so the hooks never run under a lock of the interrupted code.
//!
//! The APIC timer runs in one-shot mode. Ticks are due at fixed multiples of the
//! period on the TSC clock, so neither an idle wait, which borrows the timer for
//! an earlier wakeup, nor a late interrupt moves the ticks that follow.

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use crate::exceptions::{TrapFrame, NO_SYSCALL};
use crate::kernel::apic;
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
    /// Invoked on a periodic scheduler tick taken from user mode.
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

static HOOKS: AtomicPtr<IrqHooks> = AtomicPtr::new(core::ptr::null_mut());
static VERIFIED: AtomicBool = AtomicBool::new(false);
static ARMED: AtomicBool = AtomicBool::new(false);
/// Period of the tick.
static PERIOD_NS: AtomicU64 = AtomicU64::new(0);
/// Uptime at which the next tick is due. The timer never expires later.
static NEXT_TICK_NS: AtomicU64 = AtomicU64::new(0);
/// A tick interrupted the kernel and has not been handled.
static KERNEL_TICK: AtomicBool = AtomicBool::new(false);
static IRQ_TICK_COUNT: AtomicUsize = AtomicUsize::new(0);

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

/// Sets the timer for the next tick.
fn program_tick(now: u64) -> bool {
    let left = NEXT_TICK_NS.load(Ordering::Acquire).saturating_sub(now);
    apic::arm_oneshot(left.div_ceil(1_000))
}

fn arm(ms: u64) -> bool {
    let period = ms.saturating_mul(1_000_000);
    let now = timer::uptime_ns();
    NEXT_TICK_NS.store(now.saturating_add(period), Ordering::Release);
    if !program_tick(now) {
        stop_timer();
        return false;
    }
    PERIOD_NS.store(period, Ordering::Release);
    KERNEL_TICK.store(false, Ordering::Release);
    ARMED.store(true, Ordering::Release);
    true
}

/// Arms the watchdog timer tick with period `ms`.
pub fn start_watchdog(ms: u64) -> bool {
    IRQ_TICK_COUNT.store(0, Ordering::Release);
    arm(ms)
}

/// Arms the periodic scheduler tick with period `interval` ms.
pub fn start_periodic(interval: u64) -> bool {
    IRQ_TICK_COUNT.store(0, Ordering::Release);
    arm(interval)
}

/// Stops the timer. A tick already pending is ignored.
pub fn stop_timer() {
    ARMED.store(false, Ordering::Release);
    apic::stop_timer();
}

/// Returns the number of timer ticks handled since the last start.
pub fn irq_tick_count() -> usize {
    IRQ_TICK_COUNT.load(Ordering::Acquire)
}

/// Waits in the kernel for at most about `us` microseconds. With the timer armed
/// the CPU halts until an interrupt, which may come early.
pub fn idle_us(us: u64) {
    let flags = irqflags::disable_irq();
    let halt = us >= MIN_HALT_US && ARMED.load(Ordering::Acquire) && {
        let tick = NEXT_TICK_NS.load(Ordering::Acquire);
        let end = timer::uptime_ns().saturating_add(us.saturating_mul(1_000));
        // The timer is already set for a tick that comes first.
        tick <= end || apic::arm_oneshot(us)
    };
    if halt {
        // No task ran during the wait, so none is charged for a tick in it.
        // `on_irq` sets the timer for the next tick again.
        let tick = KERNEL_TICK.load(Ordering::Acquire);
        irqflags::safe_halt();
        KERNEL_TICK.store(tick, Ordering::Release);
    }
    irqflags::restore(flags);
    if !halt {
        timer::delay_us(us);
    }
}

/// Timer interrupt handler, called by the entry code after EOI.
pub fn on_irq(frame: &mut TrapFrame) {
    // Left pending by a timer stopped since: neither a tick nor a storm.
    if !ARMED.load(Ordering::Acquire) {
        return;
    }
    let now = timer::uptime_ns();
    let next = next_tick(
        NEXT_TICK_NS.load(Ordering::Acquire),
        now,
        PERIOD_NS.load(Ordering::Acquire),
    );
    if let Some(next) = next {
        NEXT_TICK_NS.store(next, Ordering::Release);
    }
    // Cannot fail on hardware: `arm` succeeded, and at least the slack is left.
    program_tick(now);
    if next.is_none() {
        // The end of an idle wait.
        return;
    }
    IRQ_TICK_COUNT.fetch_add(1, Ordering::Relaxed);
    if frame.cs & 3 == 0 {
        KERNEL_TICK.store(true, Ordering::Release);
        return;
    }
    handle_tick(frame);
}

/// Handles a tick that arrived during the system call that is about to return to
/// `frame`, as if it had interrupted the user code there.
///
/// Must be called with interrupts disabled and no locks held.
pub fn run_deferred_tick(frame: &mut TrapFrame) {
    if KERNEL_TICK.swap(false, Ordering::AcqRel) && ARMED.load(Ordering::Acquire) {
        frame.orig_rax = NO_SYSCALL;
        frame.trap_nr = apic::LOCAL_TIMER_VECTOR.into();
        handle_tick(frame);
    }
}

fn handle_tick(frame: &mut TrapFrame) {
    let Some(h) = hooks() else { return };
    let from_user = usermode::is_user_mode_active();
    if (h.interval_ms)().is_some() {
        if from_user {
            (h.on_preempt_tick)(frame);
        }
        return;
    }
    let mut reason = (h.check_tick)(true, from_user, false);
    if reason == h.abort_none && !arm(h.watchdog_tick_ms) {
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

    // One test: the layer's state is global.
    #[test]
    fn dispatch_by_mode() {
        let checks = || CHECKS.load(Ordering::Relaxed);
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
        ARMED.store(true, Ordering::Release);
        PERIOD_NS.store(10_000_000, Ordering::Release);
        let due = || NEXT_TICK_NS.store(0, Ordering::Release);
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
        ARMED.store(true, Ordering::Release);
        frame.orig_rax = 39;
        run_deferred_tick(&mut frame);
        assert_eq!((frame.orig_rax, checks()), (39, 1));

        // With one, the tick is handled then, and only once.
        due();
        on_irq(&mut kernel_frame);
        assert_eq!((irq_tick_count(), checks()), (3, 1));
        run_deferred_tick(&mut frame);
        assert_eq!((frame.orig_rax, checks()), (NO_SYSCALL, 2));
        ARMED.store(true, Ordering::Release);
        run_deferred_tick(&mut frame);
        assert_eq!(checks(), 2);

        // A timer stopped in between cancels it.
        due();
        on_irq(&mut kernel_frame);
        stop_timer();
        run_deferred_tick(&mut frame);
        assert_eq!(checks(), 2);
    }
}
