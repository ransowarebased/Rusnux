//! IRQ hook contract of the x86-64 HAL (Linux `arch/x86/kernel/irq.c`).
//!
//! No interrupt controller or timer is driven from here yet, so every operation
//! is a stub. It differs from `rusnux_asm_generic::irq` only in that the hooks
//! receive the x86-64 [`TrapFrame`].

use crate::exceptions::TrapFrame;

/// Callbacks supplied by the kernel tick and watchdog subsystems.
pub struct IrqHooks {
    /// Active periodic tick interval in ms.
    pub interval_ms: fn() -> Option<u64>,
    /// Preemptive tick callback.
    pub on_preempt_tick: fn(&mut TrapFrame),
    /// Watchdog abort predicate.
    pub aborted: fn() -> bool,
    /// Clear watchdog abort state.
    pub clear_abort: fn(),
    /// Record timer storm abort.
    pub timer_storm: fn(),
    /// Evaluate watchdog tick.
    pub check_tick: fn(valid: bool, from_user: bool, probing: bool) -> u8,
    /// Handle watchdog abort.
    pub abort_tick: fn(frame: &mut TrapFrame, reason: u8, probing: bool, from_user: bool),
    /// Watchdog re-arm period in ms.
    pub watchdog_tick_ms: u64,
    /// Continue abort code.
    pub abort_none: u8,
    /// Timer storm abort code.
    pub abort_timer_storm: u8,
}

/// Registers IRQ hooks (stub).
pub fn register_hooks(_hooks: &'static IrqHooks) {}

/// Initializes platform IRQ routing (stub).
pub fn init_irqs() {}

/// Returns whether the timer IRQ route has been verified (stub: `false`).
pub fn verified() -> bool {
    false
}

/// Starts the watchdog timer (stub: `false`).
pub fn start_watchdog(_ms: u64) -> bool {
    false
}

/// Starts the periodic scheduler tick (stub: `false`).
pub fn start_periodic(_interval: u64) -> bool {
    false
}

/// Stops the timer (stub).
pub fn stop_timer() {}

/// Returns the valid timer tick count (stub: `0`).
pub fn irq_tick_count() -> usize {
    0
}

/// Initializes the preemption route (stub: `false`).
pub fn init_preempt_route(_gic: crate::gic::Gic, _ppis: (u32, u32)) -> bool {
    false
}
