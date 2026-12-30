//! Periodic EL0 scheduler tick. An interval of zero means scheduling is stopped.
use crate::{irq, watchdog};
use core::sync::atomic::{AtomicU64, Ordering};

/// Default preemptive EL0 scheduler tick interval (10 ms).
pub(super) const DEFAULT_PREEMPT_TICK_MS: u64 = 10;

static INTERVAL_MS: AtomicU64 = AtomicU64::new(0);

pub(super) fn interval_ms() -> Option<u64> {
    match INTERVAL_MS.load(Ordering::Acquire) {
        0 => None,
        ms => Some(ms),
    }
}

pub(super) fn begin_el0_preempt(tick_ms: u64) -> bool {
    let interval = tick_ms.max(1);
    watchdog::reset_deadline();
    INTERVAL_MS.store(interval, Ordering::Release);
    if !irq::start_periodic(interval) {
        INTERVAL_MS.store(0, Ordering::Release);
        return false;
    }
    true
}

pub(super) fn end_el0_preempt() {
    INTERVAL_MS.store(0, Ordering::Release);
    irq::stop_timer();
}
