//! IRQ layer of the x86-64 HAL (Linux `arch/x86/kernel/irq.c`): the scheduler
//! tick and watchdog, both driven by the local APIC timer.
//!
//! The API is that of the ARM64 layer, with the x86-64 [`TrapFrame`] in the
//! hooks. Interrupts are only enabled in ring 3, so every tick dispatched here
//! interrupted a user task; one that expires in the kernel stays pending until
//! the return to user space.

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

use crate::exceptions::TrapFrame;
use crate::kernel::apic;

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
static ARMED: AtomicBool = AtomicBool::new(false);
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

/// Returns `true` once the timer is calibrated and can be armed. Unlike ARM64,
/// delivery is not probed first.
pub fn verified() -> bool {
    apic::timer_calibrated()
}

fn arm(ms: u64) -> bool {
    if !apic::arm_periodic(ms) {
        stop_timer();
        return false;
    }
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

/// Timer interrupt handler, called by the entry code after EOI.
pub fn on_irq(frame: &mut TrapFrame) {
    // Left pending by a timer stopped since: neither a tick nor a storm.
    if !ARMED.load(Ordering::Acquire) {
        return;
    }
    IRQ_TICK_COUNT.fetch_add(1, Ordering::Relaxed);
    let Some(h) = hooks() else { return };
    let from_user = frame.cs & 3 == 3 && crate::usermode::is_user_mode_active();
    if (h.interval_ms)().is_some() {
        // The periodic timer reloads itself.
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
    use super::*;
    use core::sync::atomic::AtomicU64;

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

    // One test: the layer's state is global.
    #[test]
    fn dispatch_by_mode() {
        register_hooks(&TEST_HOOKS);
        assert!(!verified());
        assert!(!start_periodic(10));
        assert!(!start_watchdog(250));
        let mut frame = TrapFrame::empty_user();

        // A tick left over from a stopped timer does nothing.
        on_irq(&mut frame);
        assert_eq!(irq_tick_count(), 0);
        assert_eq!(CHECKS.load(Ordering::Relaxed), 0);

        // Scheduler mode: no watchdog check, and no preemption outside ring 3.
        INTERVAL.store(10, Ordering::Relaxed);
        ARMED.store(true, Ordering::Release);
        on_irq(&mut frame);
        assert_eq!(irq_tick_count(), 1);
        assert_eq!(PREEMPTS.load(Ordering::Relaxed), 0);
        assert_eq!(CHECKS.load(Ordering::Relaxed), 0);

        // Watchdog mode: a re-arm that fails (host) aborts as a storm.
        INTERVAL.store(0, Ordering::Relaxed);
        on_irq(&mut frame);
        assert_eq!(CHECKS.load(Ordering::Relaxed), 1);
        assert_eq!(ABORTED_WITH.load(Ordering::Relaxed), 5);
        on_irq(&mut frame);
        assert_eq!(irq_tick_count(), 2);
    }
}
