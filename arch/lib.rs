#![no_std]
//! Unified architecture abstraction facade for `rusnux`.
//!
//! This crate is the **single** `#[cfg(target_arch = ...)]` dispatch point in
//! the kernel. Every generic crate (`kernel/`, `mm/`, `fs/`, `include/linux/`,
//! `lib/`, `drivers/`, `init/`) imports architecture primitives from here so
//! host tests (`x86_64-pc-windows-msvc`) automatically select the safe
//! `rusnux-asm-generic` fallback without executing privileged instructions.

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
use rusnux_arch_aarch64 as backend;

#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "none", target_os = "uefi")
))]
use rusnux_arch_x86 as backend;

#[cfg(not(any(
    all(target_arch = "aarch64", target_os = "none"),
    all(
        target_arch = "x86_64",
        any(target_os = "none", target_os = "uefi")
    )
)))]
use rusnux_asm_generic as backend;

pub mod abi;

pub use backend::{
    arch_timer, barrier, boot, cacheflush, context, cputype, exceptions, gic, io, irq, irqflags,
    mmu, mmu_context, once, page, pgalloc, power, processor, psci, psci_ctl, smccc, smp, spinlock,
    sync, sysreg, timer, tlbflush, usermode,
};

pub use boot::BootInfo;
pub use context::TaskContext;
pub use exceptions::{ExceptionSource, TrapFrame};
pub use gic::{Gic, InterruptController, TriggerMode, SPURIOUS_IRQ_ID};
pub use once::Once;
pub use psci::{Conduit, PsciClient, PsciError, SmcccResult};
pub use smp::{
    bring_up_secondaries, cpu_id, mpidr_affinity_key, online_cpu_count, online_cpu_mask,
    secondary_entry_addr, set_secondary_vbar, SmpReport, MAX_CPUS, ONLINE_CPU_COUNT,
    ONLINE_CPU_MASK, SECONDARY_STACK_SIZE,
};
pub use spinlock::{IrqSafeSpinLock, SpinLock};
pub use usermode::{enter_user_mode, enter_user_mode_with_spsr, exit_user_mode, set_user_ttbr0};

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_arm64_mm::{init as memory, paging};
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_arm64_process as process;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use rusnux_arm64_traps as traps;
