//! EL0 user-mode transition and clean exit unwind back into EL1.
//!
//! [`enter_user_mode`] saves the calling EL1 kernel context (callee-saved GPRs
//! `x19..x30` and `sp`) into a per-CPU static save slot, installs `ELR_EL1`,
//! `SPSR_EL1`, and `SP_EL0`, and executes `eret` to start running at EL0.
//!
//! When the EL0 process calls `SYS_EXIT` or `SYS_EXIT_GROUP`, the syscall
//! handler calls [`exit_user_mode`], which restores the saved EL1 callee-saved
//! context and returns the process exit code directly from [`enter_user_mode`].

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use crate::{barrier, irqflags, sysreg, tlbflush};

/// Default `SPSR_EL1` for entering EL0t (64-bit user mode) with interrupts masked
/// (`DAIF = 0b1111`) for deterministic bring-up.
pub const SPSR_EL0T_MASKED: u64 = 0x3c0;
/// `SPSR_EL1` for entering EL0t with IRQ unmasked (`D=1, A=1, I=0, F=1`, `M=EL0t`)
/// so EL1 timer/watchdog IRQs can preempt untrusted EL0 code.
pub const SPSR_EL0T_IRQ_UNMASKED: u64 = 0x340;
/// `SPSR_EL1` for entering EL0t with all interrupts unmasked.
pub const SPSR_EL0T_UNMASKED: u64 = 0x0;

/// Callee-saved EL1 kernel return frame used by `enter_user_mode` / `exit_user_mode`.
#[repr(C)]
#[derive(Clone, Copy)]
struct KernelReturnState {
    /// `x19..x30` (12 × 8 = 96 bytes)
    regs: [u64; 12],
    /// Saved EL1 `sp` (`sp_el1`)
    sp: u64,
    /// Saved `DAIF`
    daif: u64,
}

impl KernelReturnState {
    const fn zeroed() -> Self {
        Self {
            regs: [0; 12],
            sp: 0,
            daif: 0,
        }
    }
}

/// Single-CPU EL1 return-state slot shared with the assembly trampolines.
///
/// Only the CPU executing the active EL0 transition accesses this slot while
/// `USER_ACTIVE` guards against re-entry.
#[repr(transparent)]
struct UserReturnSlot(core::cell::UnsafeCell<KernelReturnState>);

// SAFETY: Guarded by the single active EL0 transition tracked by `USER_ACTIVE`.
unsafe impl Sync for UserReturnSlot {}

#[no_mangle]
static __RUSNUX_USER_RETURN_STATE: UserReturnSlot =
    UserReturnSlot(core::cell::UnsafeCell::new(KernelReturnState::zeroed()));
static USER_ACTIVE: AtomicBool = AtomicBool::new(false);
static LAST_EXIT_CODE: AtomicI32 = AtomicI32::new(0);

extern "C" {
    fn __rusnux_enter_user_asm(entry: u64, user_sp: u64, arg0: u64, spsr: u64) -> i32;
    fn __rusnux_exit_user_asm(exit_code: i32) -> !;
}

/// Returns `true` if a process entered via [`enter_user_mode`] is currently active.
#[inline]
pub fn is_user_mode_active() -> bool {
    USER_ACTIVE.load(Ordering::Acquire)
}

/// Returns the exit code recorded by the most recent [`exit_user_mode`] call.
#[inline]
pub fn last_exit_code() -> i32 {
    LAST_EXIT_CODE.load(Ordering::Acquire)
}

/// Switches `TTBR0_EL1` to `pa` with `asid` and invalidates TLB entries.
///
/// # Safety
/// `pa` must point to a valid, 4 KiB-aligned page table that keeps currently
/// executing EL1 code/stack reachable (or `TTBR1_EL1` must map the kernel).
pub unsafe fn set_user_ttbr0(pa: u64, asid: u16) {
    let val = (u64::from(asid) << 48) | (pa & 0x0000_FFFF_FFFF_F000);
    barrier::dsb_ish();
    // SAFETY: The caller supplies a valid, aligned translation table.
    unsafe { sysreg::write_ttbr0_el1(val) };
    barrier::isb();
    if asid == 0 {
        tlbflush::tlbi_vmalle1is();
    } else {
        let arg = u64::from(asid) << 48;
        // SAFETY: The caller runs at EL1 with permission to invalidate this ASID.
        unsafe { asm!("tlbi aside1is, {}", in(reg) arg, options(nostack, preserves_flags)) };
        barrier::dsb_ish();
        barrier::isb();
    }
}

/// Transitions from EL1 to EL0t at `entry` with `SP_EL0 = user_sp`, `x0 = arg0`,
/// and `SPSR_EL1 = spsr`.
///
/// Returns the exit code passed to [`exit_user_mode`] when the user process exits.
///
/// # Safety
/// Must be called from EL1 with valid EL0-accessible mappings covering `entry`
/// (executable) and the stack below `user_sp` (read/write, 16-byte aligned).
pub unsafe fn enter_user_mode_with_spsr(entry: u64, user_sp: u64, arg0: u64, spsr: u64) -> i32 {
    debug_assert_eq!(sysreg::current_el(), 1, "enter_user_mode requires EL1");
    let prev_daif = irqflags::read_daif();
    // SAFETY: The EL0 transition owns the shared return slot until control returns.
    unsafe { (*__RUSNUX_USER_RETURN_STATE.0.get()).daif = prev_daif };
    USER_ACTIVE.store(true, Ordering::Release);

    // SAFETY: The caller establishes the required EL1 and user mapping state.
    let code = unsafe { __rusnux_enter_user_asm(entry, user_sp & !0xf, arg0, spsr) };

    USER_ACTIVE.store(false, Ordering::Release);
    LAST_EXIT_CODE.store(code, Ordering::Release);
    // SAFETY: The saved return state is still valid after the assembly transition.
    let saved_daif = unsafe { (*__RUSNUX_USER_RETURN_STATE.0.get()).daif };
    irqflags::restore_daif(saved_daif);
    code
}

/// Transitions from EL1 to EL0t using masked exceptions ([`SPSR_EL0T_MASKED`])
/// for deterministic bring-up.
///
/// # Safety
/// Same requirements as [`enter_user_mode_with_spsr`].
#[inline]
pub unsafe fn enter_user_mode(entry: u64, user_sp: u64, arg0: u64) -> i32 {
    // SAFETY: The caller establishes the required EL1 and user mapping state.
    unsafe { enter_user_mode_with_spsr(entry, user_sp, arg0, SPSR_EL0T_MASKED) }
}

/// Unwinds immediately back to the saved EL1 caller of [`enter_user_mode`],
/// causing it to return `code`.
///
/// Uses an atomic swap on `USER_ACTIVE` so calling `exit_user_mode` from an IRQ
/// watchdog cannot re-enter unwind once another path has already exited.
///
/// # Safety
/// Must only be called while an [`enter_user_mode`] invocation is active on
/// the current CPU. When called from IRQ context, the caller **must**
/// acknowledge the timer/source, call `gic.end_of_irq(intid)`, and release any
/// kernel spinlocks (e.g. `RUNTIME` / `USB_DBG`) before calling this function
/// so GICv3 active-priority state (`ICC_AP1R`) and locks are not stranded.
pub unsafe fn exit_user_mode(code: i32) -> ! {
    LAST_EXIT_CODE.store(code, Ordering::Release);
    if !USER_ACTIVE.swap(false, Ordering::AcqRel) {
        crate::boot::park_cpu();
    }
    // SAFETY: The active transition saved the EL1 context on this CPU.
    unsafe { __rusnux_exit_user_asm(code) }
}

global_asm!(
    ".section .text, \"ax\", %progbits",
    ".global __rusnux_enter_user_asm",
    ".balign 4",
    "__rusnux_enter_user_asm:",
    // x0 = entry, x1 = user_sp, x2 = arg0, x3 = spsr
    // Save callee-saved kernel registers + sp_el1 into __RUSNUX_USER_RETURN_STATE.
    "    adrp x9, __RUSNUX_USER_RETURN_STATE",
    "    add  x9, x9, :lo12:__RUSNUX_USER_RETURN_STATE",
    "    stp x19, x20, [x9, #0]",
    "    stp x21, x22, [x9, #16]",
    "    stp x23, x24, [x9, #32]",
    "    stp x25, x26, [x9, #48]",
    "    stp x27, x28, [x9, #64]",
    "    stp x29, x30, [x9, #80]",
    // The non-local exit skips the trap epilogue. Preserve the AAPCS64
    // callee-saved SIMD lanes and FP configuration on the EL1 stack too.
    "    sub sp, sp, #80",
    "    stp d8, d9, [sp, #0]",
    "    stp d10, d11, [sp, #16]",
    "    stp d12, d13, [sp, #32]",
    "    stp d14, d15, [sp, #48]",
    "    mrs x10, fpcr",
    "    mrs x11, fpsr",
    "    stp x10, x11, [sp, #64]",
    "    msr fpcr, xzr",
    "    msr fpsr, xzr",
    "    mov x10, sp",
    "    str x10, [x9, #96]",

    // Prepare EL0t architectural state (clear tpidr_el0 so stale TLS pointers never leak).
    "    msr daifset, #0xf",
    "    msr tpidr_el0, xzr",
    // EL0VCTEN permits vDSO reads of CNTVCT_EL0 and CNTFRQ_EL0.
    "    mrs x9, cntkctl_el1",
    "    orr x9, x9, #2",
    "    msr cntkctl_el1, x9",
    "    msr elr_el1, x0",
    "    msr sp_el0, x1",
    "    msr spsr_el1, x3",
    "    mov x0, x2",

    // Clear volatile registers before entering EL0 so no kernel pointers leak.
    "    mov x1, xzr",
    "    mov x2, xzr",
    "    mov x3, xzr",
    "    mov x4, xzr",
    "    mov x5, xzr",
    "    mov x6, xzr",
    "    mov x7, xzr",
    "    mov x8, xzr",
    "    mov x9, xzr",
    "    mov x10, xzr",
    "    mov x11, xzr",
    "    mov x12, xzr",
    "    mov x13, xzr",
    "    mov x14, xzr",
    "    mov x15, xzr",
    "    mov x16, xzr",
    "    mov x17, xzr",
    "    mov x18, xzr",
    "    mov x19, xzr",
    "    mov x20, xzr",
    "    mov x21, xzr",
    "    mov x22, xzr",
    "    mov x23, xzr",
    "    mov x24, xzr",
    "    mov x25, xzr",
    "    mov x26, xzr",
    "    mov x27, xzr",
    "    mov x28, xzr",
    "    mov x29, xzr",
    "    mov x30, xzr",
    "    isb",
    "    eret",

    ".global __rusnux_exit_user_asm",
    ".balign 4",
    "__rusnux_exit_user_asm:",
    // w0 = exit_code; restore EL1 context saved by __rusnux_enter_user_asm.
    "    msr daifset, #0xf",
    "    adrp x9, __RUSNUX_USER_RETURN_STATE",
    "    add  x9, x9, :lo12:__RUSNUX_USER_RETURN_STATE",
    "    ldp x19, x20, [x9, #0]",
    "    ldp x21, x22, [x9, #16]",
    "    ldp x23, x24, [x9, #32]",
    "    ldp x25, x26, [x9, #48]",
    "    ldp x27, x28, [x9, #64]",
    "    ldp x29, x30, [x9, #80]",
    "    ldr x10, [x9, #96]",
    "    mov sp, x10",
    "    ldp d8, d9, [sp, #0]",
    "    ldp d10, d11, [sp, #16]",
    "    ldp d12, d13, [sp, #32]",
    "    ldp d14, d15, [sp, #48]",
    "    ldp x10, x11, [sp, #64]",
    "    msr fpcr, x10",
    "    msr fpsr, x11",
    "    add sp, sp, #80",
    "    isb",
    "    ret",
);
