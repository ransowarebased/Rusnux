#![no_std]

//! Generic AArch64 Hardware Abstraction Layer for `rusnux`.
//!
//! Targets ARMv8-A EL1/EL2 execution on generic AArch64 platforms.
//! Zero external crates and zero Linux dependencies.

#[path = "kernel/boot.rs"]
pub mod boot;
#[path = "kernel/context.rs"]
pub mod context;
#[path = "kernel/exceptions.rs"]
pub mod exceptions;
#[path = "../../drivers/irqchip/irq-gic-common.rs"]
pub mod gic;
#[path = "mm/mmu.rs"]
pub mod mmu;
#[path = "../../lib/once.rs"]
pub mod once;
#[path = "../../drivers/firmware/psci/psci.rs"]
pub mod psci;
#[path = "kernel/smccc-call.rs"]
pub mod smccc;
#[path = "kernel/smp.rs"]
pub mod smp;
#[path = "../../kernel/locking/spinlock.rs"]
pub mod spinlock;

/// Synchronization primitives exposed through the original architecture API.
pub mod sync {
    pub use crate::once::Once;
    pub use crate::spinlock::{IrqSafeSpinLock, IrqSafeSpinLockGuard, SpinLock, SpinLockGuard};
}
#[path = "include/asm/arch_timer.rs"]
pub mod arch_timer;
#[path = "include/asm/barrier.rs"]
pub mod barrier;
#[path = "include/asm/cacheflush.rs"]
pub mod cacheflush;
#[path = "include/asm/cputype.rs"]
pub mod cputype;
#[path = "include/asm/io.rs"]
pub mod io;
#[path = "include/asm/irqflags.rs"]
pub mod irqflags;
#[path = "include/asm/sysreg.rs"]
pub mod sysreg;
#[path = "include/asm/tlbflush.rs"]
pub mod tlbflush;

/// Original register helper paths for out-of-tree users of this crate.
pub mod sysregs {
    pub use crate::mmu::{at_s1e0r_ok, at_s1e0w_ok};
    pub use crate::{
        arch_timer::*, barrier::*, cacheflush::*, cputype::*, io::*, irqflags::*, sysreg::*,
        tlbflush::*,
    };
}
#[path = "../../drivers/clocksource/arm_arch_timer.rs"]
pub mod timer;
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
