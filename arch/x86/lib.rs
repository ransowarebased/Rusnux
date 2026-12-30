#![no_std]
//! x86_64 Hardware Abstraction Layer for `rusnux`.
//!
//! Implements the shared `rusnux-arch` contract using native x86_64
//! instructions on bare-metal/UEFI targets (`pause`, `cli`/`sti`, `hlt`,
//! `mfence`/`lfence`/`sfence`, `clwb`-compatible fallback) and safe host
//! no-ops when compiled on hosted OS targets.
//!
//! Port I/O (`inb`/`outb`) is intentionally confined to this crate.

/// x86_64 memory barriers, `pause`, and `hlt` primitives.
pub mod barrier {
    use core::sync::atomic::{compiler_fence, Ordering};
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    use core::sync::atomic::fence;

    /// Full memory barrier (`mfence` on bare-metal/UEFI x86_64).
    #[inline(always)]
    pub fn mb() {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        // SAFETY: `mfence` has no privilege requirement or register/stack side effects.
        unsafe {
            core::arch::asm!("mfence", options(nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        fence(Ordering::SeqCst);
    }

    /// Read memory barrier (`lfence` on bare-metal/UEFI x86_64).
    #[inline(always)]
    pub fn rmb() {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        // SAFETY: `lfence` has no privilege requirement or register/stack side effects.
        unsafe {
            core::arch::asm!("lfence", options(nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        fence(Ordering::Acquire);
    }

    /// Write memory barrier (`sfence` on bare-metal/UEFI x86_64).
    #[inline(always)]
    pub fn wmb() {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        // SAFETY: `sfence` has no privilege requirement or register/stack side effects.
        unsafe {
            core::arch::asm!("sfence", options(nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        fence(Ordering::Release);
    }

    /// Full data synchronization barrier mapped to `mfence`.
    #[inline(always)]
    pub fn dsb_sy() {
        mb();
    }

    /// Inner-shareable data synchronization barrier mapped to `mfence`.
    #[inline(always)]
    pub fn dsb_ish() {
        mb();
    }

    /// Store data synchronization barrier mapped to `sfence`.
    #[inline(always)]
    pub fn dsb_ishst() {
        wmb();
    }

    /// Full data memory barrier mapped to `mfence`.
    #[inline(always)]
    pub fn dmb_sy() {
        mb();
    }

    /// Inner-shareable data memory barrier mapped to `mfence`.
    #[inline(always)]
    pub fn dmb_ish() {
        mb();
    }

    /// Instruction synchronization barrier fallback (compiler fence on x86_64).
    #[inline(always)]
    pub fn isb() {
        compiler_fence(Ordering::SeqCst);
    }

    /// Architectural no-op.
    #[inline(always)]
    pub fn nop() {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        // SAFETY: `nop` has no side effects.
        unsafe {
            core::arch::asm!("nop", options(nomem, nostack, preserves_flags));
        }
    }

    /// Spin-wait relaxation hint (`pause` on x86_64).
    #[inline(always)]
    pub fn cpu_relax() {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: `pause` is an unprivileged x86 spin-loop hint.
        unsafe {
            core::arch::asm!("pause", options(nomem, nostack, preserves_flags));
        }
        #[cfg(not(target_arch = "x86_64"))]
        core::hint::spin_loop();
    }

    /// Wait-for-event hint mapped to `pause`.
    #[inline(always)]
    pub fn wfe() {
        cpu_relax();
    }

    /// Wait-for-interrupt (`hlt` on bare-metal/UEFI x86_64; `pause` otherwise).
    #[inline(always)]
    pub fn wfi() {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        // SAFETY: Executes at ring 0 on bare-metal/UEFI x86_64 targets.
        unsafe {
            core::arch::asm!("hlt", options(nomem, nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        cpu_relax();
    }

    /// Send-event hint (no-op on x86_64).
    #[inline(always)]
    pub fn sev() {}

    /// Permanently parks the calling CPU (`cli; hlt` loop on bare-metal/UEFI).
    #[inline(always)]
    pub fn park_cpu() -> ! {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        loop {
            // SAFETY: Disables maskable interrupts and halts the ring-0 CPU forever.
            unsafe {
                core::arch::asm!("cli", "hlt", options(nomem, nostack));
            }
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        loop {
            cpu_relax();
        }
    }
}

/// x86_64 cache maintenance stubs.
///
/// Standard x86_64 WB RAM is cache-coherent for DMA; explicit `clwb`/`clflushopt`
/// requires CPUID feature probing not yet wired into early boot.
pub mod cacheflush {
    /// Returns the architectural x86_64 cache line size (64 bytes).
    #[inline(always)]
    pub fn dcache_line_size() -> usize {
        64
    }

    /// Cleans D-cache range (ordered via `sfence`; TODO: probe `clwb` via CPUID).
    #[inline(always)]
    pub fn clean_dcache_range(_addr: usize, _len: usize) {
        crate::barrier::wmb();
    }

    /// Invalidates D-cache range (ordered via `lfence`; coherent on WB DRAM).
    ///
    /// # Safety
    /// Matches the architecture contract.
    #[inline(always)]
    pub unsafe fn inv_dcache_range(_addr: usize, _len: usize) {
        crate::barrier::rmb();
    }

    /// Cleans and invalidates D-cache range (ordered via `mfence`).
    #[inline(always)]
    pub fn clean_inv_dcache_range(_addr: usize, _len: usize) {
        crate::barrier::mb();
    }

    /// Invalidates instruction cache (no-op on x86_64 coherent I-cache).
    #[inline(always)]
    pub fn icache_inv_all() {
        crate::barrier::isb();
    }

    /// Flushes persistent memory range (TODO: emit `clwb` when CPUID bit is set).
    #[inline(always)]
    pub fn wb_cache_pmem(_addr: usize, _len: usize) {
        crate::barrier::wmb();
    }
}

/// x86_64 TLB invalidation (no-ops behind a fence on hosted builds).
pub mod tlbflush {
    /// Invalidates all non-global TLB entries by reloading `CR3`.
    #[inline(always)]
    pub fn tlbi_vmalle1is() {
        tlbi_vmalle1();
    }

    /// Invalidates the local TLB by reloading `CR3`.
    #[inline(always)]
    pub fn tlbi_vmalle1() {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        // SAFETY: Rewriting the current `CR3` at ring 0 changes no mapping.
        unsafe {
            core::arch::asm!("mov {0}, cr3", "mov cr3, {0}", out(reg) _, options(nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        crate::barrier::mb();
    }

    /// Invalidates the translation of one virtual address (`invlpg`).
    #[inline(always)]
    pub fn tlbi_vaae1is(va: usize) {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        // SAFETY: `invlpg` at ring 0 only discards cached translations.
        unsafe {
            core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        {
            let _ = va;
            crate::barrier::mb();
        }
    }

    /// Generic alias for full TLB flush.
    #[inline(always)]
    pub fn tlb_flush_all() {
        tlbi_vmalle1is();
    }

    /// Generic alias for single-page TLB flush.
    #[inline(always)]
    pub fn tlb_flush_page(va: usize) {
        tlbi_vaae1is(va);
    }
}

/// x86_64 interrupt-flag (`RFLAGS.IF`) helpers.
pub mod irqflags {
    pub use rusnux_asm_generic::irqflags::daif;

    const RFLAGS_IF: u64 = 1 << 9;

    /// Reads current `RFLAGS` (returns `0` on host builds).
    #[inline(always)]
    pub fn read_daif() -> u64 {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        {
            let flags: u64;
            // SAFETY: Reading `RFLAGS` has no side effects.
            unsafe {
                core::arch::asm!("pushfq", "pop {}", out(reg) flags, options(nomem, preserves_flags));
            }
            flags
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        0
    }

    /// Writes `RFLAGS.IF` based on `val` (no-op on host builds).
    #[inline(always)]
    pub fn write_daif(val: u64) {
        if (val & RFLAGS_IF) != 0 {
            enable_irq();
        } else {
            let _ = disable_irq();
        }
    }

    /// Executes `cli` and returns the prior `RFLAGS` value.
    #[inline(always)]
    pub fn disable_irq() -> u64 {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        {
            let flags = read_daif();
            // SAFETY: Runs at ring 0 on bare-metal/UEFI x86_64 targets.
            unsafe {
                core::arch::asm!("cli", options(nomem, nostack));
            }
            flags
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        0
    }

    /// Executes `sti` on bare-metal/UEFI x86_64.
    #[inline(always)]
    pub fn enable_irq() {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        // SAFETY: Runs at ring 0 on bare-metal/UEFI x86_64 targets.
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack));
        }
    }

    /// Masks local maskable interrupts and returns previous `RFLAGS`.
    #[inline(always)]
    pub fn disable_all_exceptions() -> u64 {
        disable_irq()
    }

    /// Restores `RFLAGS.IF` from a saved `RFLAGS` snapshot.
    #[inline(always)]
    pub fn restore_daif(prev: u64) {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        {
            if (prev & RFLAGS_IF) != 0 {
                enable_irq();
            }
        }
        #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
        let _ = prev;
    }

    /// Generic alias for [`disable_irq`].
    #[inline(always)]
    pub fn save_and_disable() -> u64 {
        disable_irq()
    }

    /// Generic alias for [`restore_daif`].
    #[inline(always)]
    pub fn restore(prev: u64) {
        restore_daif(prev);
    }

    /// RAII guard keeping `RFLAGS.IF` cleared for its scope.
    pub struct IrqGuard {
        prev: u64,
    }

    impl IrqGuard {
        /// Clears `IF` and returns a guard that restores prior state on drop.
        #[inline(always)]
        pub fn new() -> Self {
            Self {
                prev: disable_irq(),
            }
        }
    }

    impl Default for IrqGuard {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Drop for IrqGuard {
        #[inline(always)]
        fn drop(&mut self) {
            restore_daif(self.prev);
        }
    }

    /// Runs `f` with local interrupts disabled.
    #[inline(always)]
    pub fn with_irqs_disabled<R, F: FnOnce() -> R>(f: F) -> R {
        let _guard = IrqGuard::new();
        f()
    }
}

/// x86_64 MMIO accessors (plus crate-private/x86-only port I/O).
pub mod io {
    pub use rusnux_asm_generic::io::{
        mmio_read16, mmio_read32, mmio_read64, mmio_read8, mmio_write16, mmio_write32,
        mmio_write64, mmio_write8,
    };

    /// Reads an 8-bit value from an x86 I/O port (x86-only helper).
    ///
    /// # Safety
    /// Caller must run at ring 0 and address a valid I/O port.
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    #[inline(always)]
    pub unsafe fn inb(port: u16) -> u8 {
        let val: u8;
        // SAFETY: Caller guarantees ring-0 privilege and valid port number.
        unsafe {
            core::arch::asm!("in al, dx", in("dx") port, out("al") val, options(nostack, preserves_flags));
        }
        val
    }

    /// Writes an 8-bit value to an x86 I/O port (x86-only helper).
    ///
    /// # Safety
    /// Caller must run at ring 0 and address a valid I/O port.
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    #[inline(always)]
    pub unsafe fn outb(port: u16, val: u8) {
        // SAFETY: Caller guarantees ring-0 privilege and valid port number.
        unsafe {
            core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nostack, preserves_flags));
        }
    }
}

/// x86_64 IRQ operations backend wired into the shared generic spinlocks.
pub struct X86IrqOps;

impl rusnux_asm_generic::spinlock::IrqOps for X86IrqOps {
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

/// Spinlocks bound to [`X86IrqOps`].
pub mod spinlock {
    /// x86_64 spinlock using `pause`.
    pub type SpinLock<T> = rusnux_asm_generic::spinlock::GenericSpinLock<T, super::X86IrqOps>;
    /// x86_64 spinlock guard.
    pub type SpinLockGuard<'a, T> =
        rusnux_asm_generic::spinlock::GenericSpinLockGuard<'a, T, super::X86IrqOps>;
    /// x86_64 IRQ-safe spinlock using `cli`/`sti` and `pause`.
    pub type IrqSafeSpinLock<T> =
        rusnux_asm_generic::spinlock::GenericIrqSafeSpinLock<T, super::X86IrqOps>;
    /// x86_64 IRQ-safe spinlock guard.
    pub type IrqSafeSpinLockGuard<'a, T> =
        rusnux_asm_generic::spinlock::GenericIrqSafeSpinLockGuard<'a, T, super::X86IrqOps>;
}

/// Synchronization primitive convenience re-exports.
pub mod sync {
    pub use crate::once::Once;
    pub use crate::spinlock::{IrqSafeSpinLock, IrqSafeSpinLockGuard, SpinLock, SpinLockGuard};
}

/// x86_64 power/idle/debug helpers.
pub mod power {
    /// Configures reset method (stub returns `false`; TODO: ACPI/PS2 reset).
    pub fn set_reset_method(_method: &str) -> bool {
        false
    }

    /// Resets the machine (parks; TODO: triple-fault/ACPI reset).
    pub fn system_reset() -> ! {
        park_cpu()
    }

    /// Powers off the machine (parks; TODO: ACPI S5 poweroff).
    pub fn system_off() -> ! {
        park_cpu()
    }

    /// Idles the CPU until the next interrupt (`hlt`).
    #[inline]
    pub fn idle_cpu() {
        crate::barrier::wfi();
    }

    /// Parks the CPU indefinitely (`cli; hlt`).
    #[inline]
    pub fn park_cpu() -> ! {
        crate::barrier::park_cpu()
    }

    /// Emits `int3` breakpoint trap on bare-metal/UEFI x86_64.
    #[inline]
    pub fn debug_break() {
        #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
        // SAFETY: Intentional software breakpoint trap.
        unsafe {
            core::arch::asm!("int3", options(nomem, nostack));
        }
    }
}

pub use rusnux_asm_generic::{
    arch_timer, boot, context, cputype, gic, once, processor, psci, psci_ctl, smccc, smp, sysreg,
    timer, usermode,
};

/// x86-64 IRQ hook contract (the hooks take the x86-64 trap frame).
#[path = "kernel/irq.rs"]
pub mod irq;

/// x86-64 four-level page tables.
#[path = "mm/pgtable.rs"]
pub mod mmu;

/// x86-64 page-table page allocation helpers.
#[path = "include/asm/pgalloc.rs"]
pub mod pgalloc;

/// x86-64 address-space switch.
#[path = "include/asm/mmu_context.rs"]
pub mod mmu_context;

/// x86-64 trap frame (`pt_regs`) and syscall register convention.
#[path = "include/asm/ptrace.rs"]
pub mod exceptions;

/// Page constants and flag re-exports.
pub mod page {
    pub use crate::mmu::{MemAttr, PageFlags, PAGE_SHIFT, PAGE_SIZE};
}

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
