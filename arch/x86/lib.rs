#![no_std]
//! x86_64 Hardware Abstraction Layer for `rusnux`.
//!
//! Implements the shared `rusnux-arch` contract using native x86_64
//! instructions on bare-metal/UEFI targets (`pause`, `cli`/`sti`, `hlt`,
//! `mfence`/`lfence`/`sfence`, `clwb`-compatible fallback) and safe host
//! no-ops when compiled on hosted OS targets.

mod include;
mod entry {
    pub mod entry_64;
}
// `kernel/mod.rs` belongs to the `BOOTX64` binary rooted at `mod.rs`.
mod kernel {
    pub mod acpi;
    pub(crate) mod apic;
    pub mod irq;
    pub(crate) mod process;
    pub(crate) mod reboot;
    pub mod smp;
    pub mod tsc;
}
mod mm {
    pub mod pgtable;
}

/// x86-64 trap frame (`pt_regs`) and syscall register convention.
pub use include::asm::ptrace as exceptions;
pub use include::asm::{
    apicdef, archrandom, barrier, cacheflush, io, irqflags, mmu_context, msr, msr_index, pgalloc,
    processor, spinlock, tlbflush,
};
/// Real x86-64 Ring-3 transition and per-CPU `SYSCALL`/IDT tables.
pub use entry::entry_64 as usermode;
/// ACPI RSDP / XSDT / RSDT / MADT CPU discovery.
pub use kernel::acpi;
/// Local APIC, in xAPIC or x2APIC mode, its timer, and IPIs.
pub mod apic {
    pub use crate::kernel::apic::*;
}
/// Per-CPU tick, watchdog, and IPI IRQ layer (the hooks take the x86-64 trap frame).
pub use kernel::irq;
/// Real x86-64 SMP: AP trampoline, INIT-SIPI-SIPI bring-up, and cross-CPU IPIs.
pub use kernel::smp;
/// TSC-backed timer primitives.
pub use kernel::tsc as timer;
/// x86-64 four-level page tables.
pub use mm::pgtable as mmu;
pub use spinlock::X86IrqOps;

/// Synchronization primitive convenience re-exports.
pub mod sync {
    pub use crate::once::Once;
    pub use crate::spinlock::{IrqSafeSpinLock, IrqSafeSpinLockGuard, SpinLock, SpinLockGuard};
}

/// Power, idle and debug-trap helpers.
pub mod power {
    pub use crate::kernel::process::{debug_break, idle_cpu, park_cpu};
    pub use crate::kernel::reboot::{set_reset_method, system_off, system_reset};
}

/// Page constants and flag re-exports.
pub mod page {
    pub use crate::mmu::{MemAttr, PageFlags, PAGE_SHIFT, PAGE_SIZE};
}

/// Boot helpers (generic metadata re-exports + UEFI PE32+ `.text` extractor).
pub mod boot {
    pub mod pe;
    pub use rusnux_asm_generic::boot::*;
}

// Re-exports retained from `rusnux-asm-generic` for `rusnux-arch` API parity:
// - `once`: real lock-free `Once<T>`.
// - `gic`: ARM Generic Interrupt Controller stub. x86-64 uses the local APIC ([`apic`]).
// - `arch_timer`: ARM generic timer register stubs (`CNT*_EL0`); on x86-64 use
//   [`timer::rdtsc`] (with runtime calibration via [`timer::set_frequency_hz`]).
// - `cputype`, `sysreg`, `psci`, `psci_ctl`, `smccc`, `context`: ARM-specific or
//   generic interfaces kept so shared crates compile across targets.
pub use rusnux_asm_generic::{
    arch_timer, context, cputype, gic, once, psci, psci_ctl, smccc, sysreg,
};

pub use boot::BootInfo;
pub use context::TaskContext;
pub use exceptions::{ExceptionSource, TrapFrame};
pub use gic::{Gic, InterruptController, TriggerMode, SPURIOUS_IRQ_ID};
pub use once::Once;
pub use psci::{Conduit, PsciClient, PsciError, SmcccResult};
pub use smp::{
    bring_up_secondaries, broadcast_ipi_others, cpu_id, mpidr_affinity_key, online_cpu_count,
    online_cpu_mask, record_irq_on_current_cpu, record_tick_on_current_cpu, register_ipi_handler,
    secondary_entry_addr, send_ipi, set_current_task_id, set_secondary_vbar,
    smp_call_function_single, SmpReport, IPI_CALL_FUNC, IPI_RESCHEDULE, IPI_STOP, MAX_CPUS,
    ONLINE_CPU_COUNT, ONLINE_CPU_MASK, SECONDARY_STACK_SIZE,
};
pub use spinlock::{IrqSafeSpinLock, SpinLock};
pub use usermode::{
    enter_user_frame, enter_user_mode, enter_user_mode_with_spsr, exit_user_mode, set_user_ttbr0,
};
