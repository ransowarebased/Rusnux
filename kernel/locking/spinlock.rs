#![no_std]
//! Spinlocks and interrupt-safe guards (Linux `kernel/locking`).
//!
//! Re-exports the unified architecture-bound spinlock primitives from
//! `rusnux-arch` (which binds the shared `rusnux-asm-generic::spinlock` core
//! to the active target's `irqflags` and `cpu_relax` implementation).

pub use rusnux_arch::smp::{cpu_id, MAX_CPUS};
pub use rusnux_arch::spinlock::{
    IrqSafeSpinLock, IrqSafeSpinLockGuard, SpinLock, SpinLockGuard,
};
