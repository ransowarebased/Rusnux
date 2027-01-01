//! Per-CPU EL0 user-mode transition and clean exit unwind back into EL1.
//!
//! [`enter_user_mode`] and [`enter_user_frame`] save the calling CPU's EL1
//! kernel context (callee-saved GPRs `x19..x30`, `d8..d15`, `fpcr`/`fpsr`, and
//! `sp`) into a per-CPU static save slot indexed by `TPIDR_EL1`, install the
//! EL0 architectural state, and execute `eret` to enter EL0.
//!
//! When the EL0 process exits or is stopped via `IPI_STOP`, [`exit_user_mode`]
//! restores the calling CPU's saved EL1 callee-saved context and returns the
//! exit code directly from [`enter_user_mode`] / [`enter_user_frame`].

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use crate::exceptions::TrapFrame;
use crate::smp::MAX_CPUS;
use crate::{barrier, irqflags, smp, sysreg, tlbflush};

/// Default `SPSR_EL1` for entering EL0t (64-bit user mode) with interrupts masked
/// (`DAIF = 0b1111`) for deterministic bring-up.
pub const SPSR_EL0T_MASKED: u64 = 0x3c0;
/// `SPSR_EL1` for entering EL0t with IRQ unmasked (`D=1, A=1, I=0, F=1`, `M=EL0t`)
/// so EL1 timer/watchdog IRQs can preempt untrusted EL0 code.
pub const SPSR_EL0T_IRQ_UNMASKED: u64 = 0x340;
/// `SPSR_EL1` for entering EL0t with all interrupts unmasked.
pub const SPSR_EL0T_UNMASKED: u64 = 0x0;

/// Per-CPU callee-saved EL1 kernel return frame (128 bytes = `1 << 7` for fast
/// assembly indexing and zero cross-CPU cache-line false sharing).
#[repr(C, align(128))]
#[derive(Clone, Copy)]
struct KernelReturnState {
    /// `x19..x30` (12 × 8 = 96 bytes), offsets `0..96`.
    regs: [u64; 12],
    /// Saved EL1 `sp` (`sp_el1`), offset `96`.
    sp: u64,
    /// Saved `DAIF`, offset `104`.
    daif: u64,
    /// Explicit padding to 128 bytes (`1 << 7`).
    _pad: [u64; 2],
}

const _: () = assert!(core::mem::size_of::<KernelReturnState>() == 128);
const _: () = assert!(MAX_CPUS == 8);

impl KernelReturnState {
    const fn zeroed() -> Self {
        Self {
            regs: [0; 12],
            sp: 0,
            daif: 0,
            _pad: [0; 2],
        }
    }
}

/// Per-CPU EL1 return-state table shared with the assembly trampolines.
///
/// Each CPU exclusively accesses slot `cpu_id()` (`TPIDR_EL1`) while
/// `USER_ACTIVE[cpu]` guards against re-entry on that CPU.
#[repr(transparent)]
struct UserReturnSlots(core::cell::UnsafeCell<[KernelReturnState; MAX_CPUS]>);

// SAFETY: Each CPU accesses only its own disjoint 128-byte slot indexed by `TPIDR_EL1`.
unsafe impl Sync for UserReturnSlots {}

#[no_mangle]
static __RUSNUX_USER_RETURN_STATE: UserReturnSlots =
    UserReturnSlots(core::cell::UnsafeCell::new([KernelReturnState::zeroed(); MAX_CPUS]));
static USER_ACTIVE: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];
static LAST_EXIT_CODE: [AtomicI32; MAX_CPUS] = [const { AtomicI32::new(0) }; MAX_CPUS];

extern "C" {
    fn __rusnux_enter_user_asm(entry: u64, user_sp: u64, arg0: u64, spsr: u64) -> i32;
    fn __rusnux_enter_user_frame_asm(frame: *const TrapFrame) -> i32;
    fn __rusnux_exit_user_asm(exit_code: i32) -> !;
}

#[inline]
fn current_cpu_slot() -> usize {
    smp::cpu_id().min(MAX_CPUS - 1)
}

/// Returns `true` if a process entered via [`enter_user_mode`] or
/// [`enter_user_frame`] is currently active on the calling CPU.
#[inline]
pub fn is_user_mode_active() -> bool {
    USER_ACTIVE[current_cpu_slot()].load(Ordering::Acquire)
}

/// Returns the exit code recorded by the most recent [`exit_user_mode`] call on
/// the calling CPU.
#[inline]
pub fn last_exit_code() -> i32 {
    LAST_EXIT_CODE[current_cpu_slot()].load(Ordering::Acquire)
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
    let cpu = current_cpu_slot();
    let prev_daif = irqflags::read_daif();
    // SAFETY: Each CPU owns its disjoint slot `cpu` exclusively while active.
    unsafe { (*__RUSNUX_USER_RETURN_STATE.0.get())[cpu].daif = prev_daif };
    USER_ACTIVE[cpu].store(true, Ordering::Release);

    // SAFETY: The caller establishes the required EL1 and user mapping state.
    let code = unsafe { __rusnux_enter_user_asm(entry, user_sp & !0xf, arg0, spsr) };

    USER_ACTIVE[cpu].store(false, Ordering::Release);
    LAST_EXIT_CODE[cpu].store(code, Ordering::Release);
    // SAFETY: The saved return state for `cpu` is still valid after the unwind.
    let saved_daif = unsafe { (*__RUSNUX_USER_RETURN_STATE.0.get())[cpu].daif };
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

/// Resumes or enters an EL0t task on the calling CPU with the full register
/// state saved in `frame` (`x0..x30`, `sp_el0`, `elr_el1`, `spsr_el1`,
/// `q0..q31`, `fpcr`, `fpsr`).
///
/// Preserves the calling CPU's `TPIDR_EL0` (set by the scheduler prior to entry)
/// and returns the exit code passed to [`exit_user_mode`].
///
/// # Safety
/// Must be called from EL1 with valid EL0-accessible mappings active for `frame`
/// and no scheduler/runtime locks held.
pub unsafe fn enter_user_frame(frame: &TrapFrame) -> i32 {
    debug_assert_eq!(sysreg::current_el(), 1, "enter_user_frame requires EL1");
    let cpu = current_cpu_slot();
    let prev_daif = irqflags::read_daif();
    // SAFETY: Each CPU owns its disjoint slot `cpu` exclusively while active.
    unsafe { (*__RUSNUX_USER_RETURN_STATE.0.get())[cpu].daif = prev_daif };
    USER_ACTIVE[cpu].store(true, Ordering::Release);

    // SAFETY: The caller guarantees valid EL0 mappings and TrapFrame state.
    let code = unsafe { __rusnux_enter_user_frame_asm(core::ptr::from_ref(frame)) };

    USER_ACTIVE[cpu].store(false, Ordering::Release);
    LAST_EXIT_CODE[cpu].store(code, Ordering::Release);
    // SAFETY: The saved return state for `cpu` is still valid after the unwind.
    let saved_daif = unsafe { (*__RUSNUX_USER_RETURN_STATE.0.get())[cpu].daif };
    irqflags::restore_daif(saved_daif);
    code
}

/// Unwinds immediately back to the saved EL1 caller of [`enter_user_mode`] or
/// [`enter_user_frame`] on the calling CPU, causing it to return `code`.
///
/// Uses an atomic swap on `USER_ACTIVE[cpu]` so calling `exit_user_mode` from
/// an IRQ watchdog or `IPI_STOP` cannot re-enter unwind once another path has
/// already exited.
///
/// # Safety
/// Must only be called while an EL0 transition is active on the current CPU.
/// When called from IRQ context, the caller **must** acknowledge the source,
/// complete EOI, and release any kernel spinlocks before calling this function.
pub unsafe fn exit_user_mode(code: i32) -> ! {
    let cpu = current_cpu_slot();
    LAST_EXIT_CODE[cpu].store(code, Ordering::Release);
    if !USER_ACTIVE[cpu].swap(false, Ordering::AcqRel) {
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
    "    msr daifset, #0xf",
    // Compute x9 = &__RUSNUX_USER_RETURN_STATE[tpidr_el1 & 7] (stride = 128 bytes).
    "    mrs x9, tpidr_el1",
    "    and x9, x9, #7",
    "    lsl x9, x9, #7",
    "    adrp x10, __RUSNUX_USER_RETURN_STATE",
    "    add x10, x10, :lo12:__RUSNUX_USER_RETURN_STATE",
    "    add x9, x10, x9",
    "    stp x19, x20, [x9, #0]",
    "    stp x21, x22, [x9, #16]",
    "    stp x23, x24, [x9, #32]",
    "    stp x25, x26, [x9, #48]",
    "    stp x27, x28, [x9, #64]",
    "    stp x29, x30, [x9, #80]",
    // Preserve AAPCS64 callee-saved SIMD lanes and FP configuration on the EL1 stack.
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

    ".global __rusnux_enter_user_frame_asm",
    ".balign 4",
    "__rusnux_enter_user_frame_asm:",
    // x0 = *const TrapFrame
    "    msr daifset, #0xf",
    // Compute x9 = &__RUSNUX_USER_RETURN_STATE[tpidr_el1 & 7] (stride = 128 bytes).
    "    mrs x9, tpidr_el1",
    "    and x9, x9, #7",
    "    lsl x9, x9, #7",
    "    adrp x10, __RUSNUX_USER_RETURN_STATE",
    "    add x10, x10, :lo12:__RUSNUX_USER_RETURN_STATE",
    "    add x9, x10, x9",
    "    stp x19, x20, [x9, #0]",
    "    stp x21, x22, [x9, #16]",
    "    stp x23, x24, [x9, #32]",
    "    stp x25, x26, [x9, #48]",
    "    stp x27, x28, [x9, #64]",
    "    stp x29, x30, [x9, #80]",
    // Preserve AAPCS64 callee-saved SIMD lanes and FP configuration on the EL1 stack.
    "    sub sp, sp, #80",
    "    stp d8, d9, [sp, #0]",
    "    stp d10, d11, [sp, #16]",
    "    stp d12, d13, [sp, #32]",
    "    stp d14, d15, [sp, #48]",
    "    mrs x10, fpcr",
    "    mrs x11, fpsr",
    "    stp x10, x11, [sp, #64]",
    "    mov x10, sp",
    "    str x10, [x9, #96]",

    // Ensure EL0VCTEN is set on every CPU for vDSO counter reads.
    "    mrs x9, cntkctl_el1",
    "    orr x9, x9, #2",
    "    msr cntkctl_el1, x9",

    // Restore full FP/SIMD state from TrapFrame (offsets 288..816).
    "    ldr x2, [x0, #800]",
    "    ldr x3, [x0, #808]",
    "    msr fpcr, x2",
    "    msr fpsr, x3",
    "    ldp q0, q1, [x0, #288]",
    "    ldp q2, q3, [x0, #320]",
    "    ldp q4, q5, [x0, #352]",
    "    ldp q6, q7, [x0, #384]",
    "    ldp q8, q9, [x0, #416]",
    "    ldp q10, q11, [x0, #448]",
    "    ldp q12, q13, [x0, #480]",
    "    ldp q14, q15, [x0, #512]",
    "    ldp q16, q17, [x0, #544]",
    "    ldp q18, q19, [x0, #576]",
    "    ldp q20, q21, [x0, #608]",
    "    ldp q22, q23, [x0, #640]",
    "    ldp q24, q25, [x0, #672]",
    "    ldp q26, q27, [x0, #704]",
    "    ldp q28, q29, [x0, #736]",
    "    ldp q30, q31, [x0, #768]",

    // Restore ELR_EL1, SPSR_EL1, SP_EL0 and GPRs x0..x30 from TrapFrame.
    "    ldp x2, x3, [x0, #256]",
    "    msr elr_el1, x2",
    "    msr spsr_el1, x3",
    "    ldp x30, x2, [x0, #240]",
    "    msr sp_el0, x2",
    "    ldp x28, x29, [x0, #224]",
    "    ldp x26, x27, [x0, #208]",
    "    ldp x24, x25, [x0, #192]",
    "    ldp x22, x23, [x0, #176]",
    "    ldp x20, x21, [x0, #160]",
    "    ldp x18, x19, [x0, #144]",
    "    ldp x16, x17, [x0, #128]",
    "    ldp x14, x15, [x0, #112]",
    "    ldp x12, x13, [x0, #96]",
    "    ldp x10, x11, [x0, #80]",
    "    ldp x8, x9, [x0, #64]",
    "    ldp x6, x7, [x0, #48]",
    "    ldp x4, x5, [x0, #32]",
    "    ldp x2, x3, [x0, #16]",
    "    ldp x0, x1, [x0, #0]",
    "    isb",
    "    eret",

    ".global __rusnux_exit_user_asm",
    ".balign 4",
    "__rusnux_exit_user_asm:",
    // w0 = exit_code; restore calling CPU's EL1 context saved above.
    "    msr daifset, #0xf",
    "    mrs x9, tpidr_el1",
    "    and x9, x9, #7",
    "    lsl x9, x9, #7",
    "    adrp x10, __RUSNUX_USER_RETURN_STATE",
    "    add x10, x10, :lo12:__RUSNUX_USER_RETURN_STATE",
    "    add x9, x10, x9",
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
