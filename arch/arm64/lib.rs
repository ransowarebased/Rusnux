#![no_std]

//! Generic AArch64 Hardware Abstraction Layer for `rusnux`.
//!
//! Targets ARMv8-A EL1/EL2 execution on generic AArch64 platforms.
//! Zero external crates and zero Linux dependencies.

#[path = "kernel/head.rs"]
pub mod boot;
#[path = "include/asm/processor.rs"]
pub mod context;
#[path = "kernel/entry.rs"]
pub mod exceptions;
pub use rusnux_drv_irqchip as gic;
#[path = "mm/mmu.rs"]
pub mod mmu;
pub use rusnux_lib::once;
pub use rusnux_arm_smccc as smccc;
pub use rusnux_drv_psci as psci;
#[path = "kernel/irq.rs"]
pub mod irq;
#[path = "kernel/psci.rs"]
pub mod psci_ctl;
#[path = "kernel/syscall.rs"]
pub mod syscall;
#[path = "kernel/smp.rs"]
pub mod smp;
pub use rusnux_locking as spinlock;

/// Synchronization primitives exposed through the original architecture API.
pub mod sync {
    pub use crate::once::Once;
    pub use crate::spinlock::{IrqSafeSpinLock, IrqSafeSpinLockGuard, SpinLock, SpinLockGuard};
}
pub use rusnux_asm::{arch_timer, barrier, cacheflush, cputype, io, irqflags, sysreg, tlbflush};

/// Original register helper paths for out-of-tree users of this crate.
pub mod sysregs {
    pub use crate::mmu::{at_s1e0r_ok, at_s1e0w_ok};
    pub use crate::{
        arch_timer::*, barrier::*, cacheflush::*, cputype::*, io::*, irqflags::*, sysreg::*,
        tlbflush::*,
    };
}
pub use rusnux_drv_clocksource as timer;
#[path = "kernel/usermode.rs"]
pub mod usermode;

pub use boot::BootInfo;
pub use context::TaskContext;
pub use exceptions::{ExceptionSource, TrapFrame};
pub use gic::{Gic, GicV2, GicV3, InterruptController, TriggerMode, SPURIOUS_IRQ_ID};
pub use once::Once;
pub use psci::{Conduit, PsciClient, PsciError, SmcccResult};
pub use smp::{
    bring_up_secondaries, mpidr_affinity_key, online_cpu_count, online_cpu_mask,
    secondary_entry_addr, selftest_smp_layout, set_secondary_vbar, SmpReport, MAX_CPUS,
    ONLINE_CPU_COUNT, ONLINE_CPU_MASK, SECONDARY_STACK_SIZE,
};
pub use spinlock::{IrqSafeSpinLock, SpinLock};
pub use usermode::{enter_user_mode, enter_user_mode_with_spsr, exit_user_mode, set_user_ttbr0};
