#![no_std]

//! Generic AArch64 Hardware Abstraction Layer for `rusnux`.
//!
//! Targets ARMv8-A EL1/EL2 execution on generic AArch64 platforms.
//! Zero dependency on `rusnux-lib`, `rusnux-linux`, `rusnux-uapi`, or
//! `rusnux-locking` so the crate graph remains strictly acyclic.
//!
//! Hosted builds see only the translation-table code (`mmu`, `pgalloc`, `pgd`),
//! which needs no ARM64 instruction, so its unit tests run on the build machine.

mod include;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod kernel;
mod mm;

pub use include::asm::{pgalloc, sections};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use include::asm::{mmu_context, processor as context};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use kernel::{entry as exceptions, head as boot, irq, psci as psci_ctl, smp, usermode};
pub use mm::{mmu, pgd};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_arm_smccc as smccc;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_asm::{arch_timer, barrier, cacheflush, cputype, io, irqflags, sysreg, tlbflush};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_asm_generic::{archrandom, once};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_drv_clocksource as timer;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_drv_irqchip as gic;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_drv_psci as psci;

/// Page-size constants and flag re-exports.
pub mod page {
    pub use crate::mmu::{MemAttr, PageFlags, PAGE_SHIFT, PAGE_SIZE};
}

/// Processor context switching and user-mode TLS helpers.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod processor {
    pub use crate::context::{switch_context, TaskContext};

    /// Sets the active userspace TLS pointer (`TPIDR_EL0`).
    ///
    /// # Safety
    /// Caller guarantees `val` matches the active task/thread.
    #[inline(always)]
    pub unsafe fn set_user_tls(val: u64) {
        // SAFETY: Forwarded with caller contract.
        unsafe { crate::sysreg::write_tpidr_el0(val) };
    }

    /// Reads the active userspace TLS pointer (`TPIDR_EL0`).
    #[inline(always)]
    pub fn get_user_tls() -> u64 {
        crate::sysreg::read_tpidr_el0()
    }
}

/// Power management, idle, parking, and debug-trap hooks.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod power {
    /// Configures the firmware PSCI reset conduit from a DT method string.
    pub fn set_reset_method(method: &str) -> bool {
        if let Some(client) = crate::psci::PsciClient::from_method_str(method) {
            crate::psci_ctl::set_reset_client(client);
            true
        } else {
            false
        }
    }

    /// Resets the system via the configured PSCI conduit.
    pub fn system_reset() -> ! {
        crate::psci_ctl::reset_client().system_reset()
    }

    /// Powers off the system via the configured PSCI conduit.
    pub fn system_off() -> ! {
        crate::psci_ctl::reset_client().system_off()
    }

    /// Idles the calling CPU until the next interrupt (`wfi`).
    #[inline(always)]
    pub fn idle_cpu() {
        crate::barrier::wfi();
    }

    /// Parks the calling CPU permanently (`wfe` loop).
    #[inline(always)]
    pub fn park_cpu() -> ! {
        crate::barrier::park_cpu()
    }

    /// Triggers a synchronous debug breakpoint (`brk #0`).
    #[inline(always)]
    pub fn debug_break() {
        // SAFETY: Intentional software breakpoint trap for debug/selftest paths.
        unsafe {
            core::arch::asm!("brk #0", options(nomem, nostack));
        }
    }
}

/// AArch64 IRQ operations backend wired into the shared generic spinlocks.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub struct Arm64IrqOps;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
impl rusnux_asm_generic::spinlock::IrqOps for Arm64IrqOps {
    #[inline(always)]
    fn disable_irq() -> u64 {
        irqflags::disable_irq()
    }

    #[inline(always)]
    fn restore_irq(flags: u64) {
        irqflags::restore_daif(flags);
    }

    #[inline(always)]
    fn cpu_relax() {
        barrier::cpu_relax();
    }
}

/// Spinlocks bound to [`Arm64IrqOps`].
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod spinlock {
    /// AArch64 spinlock.
    pub type SpinLock<T> = rusnux_asm_generic::spinlock::GenericSpinLock<T, super::Arm64IrqOps>;
    /// AArch64 spinlock guard.
    pub type SpinLockGuard<'a, T> =
        rusnux_asm_generic::spinlock::GenericSpinLockGuard<'a, T, super::Arm64IrqOps>;
    /// AArch64 IRQ-safe spinlock masking `DAIF.I`.
    pub type IrqSafeSpinLock<T> =
        rusnux_asm_generic::spinlock::GenericIrqSafeSpinLock<T, super::Arm64IrqOps>;
    /// AArch64 IRQ-safe spinlock guard.
    pub type IrqSafeSpinLockGuard<'a, T> =
        rusnux_asm_generic::spinlock::GenericIrqSafeSpinLockGuard<'a, T, super::Arm64IrqOps>;
}

/// Synchronization primitives exposed through the original architecture API.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod sync {
    pub use crate::once::Once;
    pub use crate::spinlock::{IrqSafeSpinLock, IrqSafeSpinLockGuard, SpinLock, SpinLockGuard};
}

/// Original register helper paths for out-of-tree users of this crate.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod sysregs {
    pub use crate::mmu::{at_s1e0r_ok, at_s1e0w_ok};
    pub use crate::{
        arch_timer::*, barrier::*, cacheflush::*, cputype::*, io::*, irqflags::*, sysreg::*,
        tlbflush::*,
    };
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use boot::BootInfo;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use context::TaskContext;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use exceptions::{ExceptionSource, TrapFrame};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use gic::{Gic, GicV2, GicV3, InterruptController, TriggerMode, SPURIOUS_IRQ_ID};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use once::Once;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use psci::{Conduit, PsciClient, PsciError, SmcccResult};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use smp::{
    bring_up_secondaries, broadcast_ipi_others, cpu_id, mpidr_affinity_key, online_cpu_count,
    online_cpu_mask, record_irq_on_current_cpu, record_tick_on_current_cpu, register_ipi_handler,
    secondary_entry_addr, selftest_smp_layout, send_ipi, set_current_task_id, set_secondary_vbar,
    smp_call_function_single, SmpReport, IPI_CALL_FUNC, IPI_RESCHEDULE, IPI_STOP, MAX_CPUS,
    ONLINE_CPU_COUNT, ONLINE_CPU_MASK, SECONDARY_STACK_SIZE,
};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use spinlock::{IrqSafeSpinLock, SpinLock};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use usermode::{
    enter_user_frame, enter_user_mode, enter_user_mode_with_spsr, exit_user_mode, set_user_ttbr0,
};
