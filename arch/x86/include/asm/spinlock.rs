//! Spinlocks built on `cli`/`sti` and `pause` (Linux
//! `arch/x86/include/asm/spinlock.h`).

/// x86_64 IRQ operations backend wired into the shared generic spinlocks.
pub struct X86IrqOps;

impl rusnux_asm_generic::spinlock::IrqOps for X86IrqOps {
    #[inline(always)]
    fn disable_irq() -> u64 {
        crate::irqflags::disable_irq()
    }

    #[inline(always)]
    fn restore_irq(flags: u64) {
        crate::irqflags::restore_daif(flags);
    }

    #[inline(always)]
    fn cpu_relax() {
        crate::barrier::cpu_relax();
    }
}

/// x86_64 spinlock using `pause`.
pub type SpinLock<T> = rusnux_asm_generic::spinlock::GenericSpinLock<T, X86IrqOps>;
/// x86_64 spinlock guard.
pub type SpinLockGuard<'a, T> =
    rusnux_asm_generic::spinlock::GenericSpinLockGuard<'a, T, X86IrqOps>;
/// x86_64 IRQ-safe spinlock using `cli`/`sti` and `pause`.
pub type IrqSafeSpinLock<T> = rusnux_asm_generic::spinlock::GenericIrqSafeSpinLock<T, X86IrqOps>;
/// x86_64 IRQ-safe spinlock guard.
pub type IrqSafeSpinLockGuard<'a, T> =
    rusnux_asm_generic::spinlock::GenericIrqSafeSpinLockGuard<'a, T, X86IrqOps>;
