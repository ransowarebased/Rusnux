#![no_std]

//! Generic AArch64 Hardware Abstraction Layer for `rusnux`.
//!
//! Targets ARMv8-A EL1 execution (including Qualcomm SM6125/ginkgo under
//! signed Qualcomm `hyp`) as well as QEMU `virt` (EL1 or EL2).
//! Zero external crates and zero Linux dependencies.

#[path = "kernel/boot.rs"]
pub mod boot;
#[path = "kernel/context.rs"]
pub mod context;
#[path = "kernel/exceptions.rs"]
pub mod exceptions;
#[path = "kernel/gic.rs"]
pub mod gic;
#[path = "mm/mmu.rs"]
pub mod mmu;
#[path = "kernel/psci.rs"]
pub mod psci;
#[path = "kernel/smp.rs"]
pub mod smp;
#[path = "kernel/sync.rs"]
pub mod sync;
#[path = "kernel/sysregs.rs"]
pub mod sysregs;
#[path = "kernel/timer.rs"]
pub mod timer;
#[path = "kernel/usermode.rs"]
pub mod usermode;

pub use boot::BootInfo;
pub use context::TaskContext;
pub use exceptions::{ExceptionSource, TrapFrame};
pub use gic::{GicV2, GicV3, InterruptController, TriggerMode, SPURIOUS_IRQ_ID};
pub use psci::{Conduit, PsciClient, PsciError, SmcccResult};
pub use smp::{
    bring_up_secondaries, mpidr_affinity_key, online_cpu_count, online_cpu_mask,
    secondary_entry_addr, selftest_smp_layout, set_secondary_vbar, SmpReport, MAX_CPUS,
    ONLINE_CPU_COUNT, ONLINE_CPU_MASK, SECONDARY_STACK_SIZE,
};
pub use sync::{IrqSafeSpinLock, Once, SpinLock};
pub use usermode::{enter_user_mode, enter_user_mode_with_spsr, exit_user_mode, set_user_ttbr0};
