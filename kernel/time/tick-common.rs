//! Periodic EL0 scheduler tick. An interval of zero means scheduling is stopped.
use crate::watchdog;
use core::sync::atomic::{AtomicU64, Ordering};
use rusnux_arch_aarch64::irq;

/// Default preemptive EL0 scheduler tick interval (10 ms).
pub const DEFAULT_PREEMPT_TICK_MS: u64 = 10;

static INTERVAL_MS: AtomicU64 = AtomicU64::new(0);

/// Returns the active periodic tick interval in milliseconds, if running.
pub fn interval_ms() -> Option<u64> {
    match INTERVAL_MS.load(Ordering::Acquire) {
        0 => None,
        ms => Some(ms),
    }
}

/// Starts periodic EL0 preemption with period `tick_ms` (clamped to at least 1 ms).
pub fn begin_el0_preempt(tick_ms: u64) -> bool {
    watchdog::install_irq_hooks();
    let interval = tick_ms.max(1);
    watchdog::reset_deadline();
    INTERVAL_MS.store(interval, Ordering::Release);
    if !irq::start_periodic(interval) {
        INTERVAL_MS.store(0, Ordering::Release);
        return false;
    }
    true
}

/// Stops periodic EL0 preemption and disarms the timer.
pub fn end_el0_preempt() {
    INTERVAL_MS.store(0, Ordering::Release);
    irq::stop_timer();
}
