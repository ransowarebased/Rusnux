//! AArch64 callee-saved task context and cooperative/preemptive switch stub.

/// Callee-saved registers per AAPCS64, plus `sp` and `tpidr_el0` (TLS).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaskContext {
    /// Callee-saved general-purpose register `x19`.
    pub x19: u64,
    /// Callee-saved general-purpose register `x20`.
    pub x20: u64,
    /// Callee-saved general-purpose register `x21`.
    pub x21: u64,
    /// Callee-saved general-purpose register `x22`.
    pub x22: u64,
    /// Callee-saved general-purpose register `x23`.
    pub x23: u64,
    /// Callee-saved general-purpose register `x24`.
    pub x24: u64,
    /// Callee-saved general-purpose register `x25`.
    pub x25: u64,
    /// Callee-saved general-purpose register `x26`.
    pub x26: u64,
    /// Callee-saved general-purpose register `x27`.
    pub x27: u64,
    /// Callee-saved general-purpose register `x28`.
    pub x28: u64,
    /// Frame pointer register `x29` (`fp`).
    pub fp: u64,
    /// Link register `x30` (`lr`).
    pub lr: u64,
    /// Saved stack pointer (`sp`).
    pub sp: u64,
    /// Userspace thread-local storage pointer (`TPIDR_EL0`).
    pub tpidr_el0: u64,
}

impl TaskContext {
    /// Creates an initial context that will jump to `entry` with 16-byte-aligned `stack_top`.
    pub const fn new(entry_addr: usize, stack_top: usize) -> Self {
        Self {
            x19: 0,
            x20: 0,
            x21: 0,
            x22: 0,
            x23: 0,
            x24: 0,
            x25: 0,
            x26: 0,
            x27: 0,
            x28: 0,
            fp: 0,
            lr: entry_addr as u64,
            sp: (stack_top & !0xf) as u64,
            tpidr_el0: 0,
        }
    }
}

extern "C" {
    fn __rusnux_switch_context(old: *mut TaskContext, new: *const TaskContext);
}

/// Saves callee-saved state into `*old` and resumes execution from `*new`.
///
/// # Safety
/// Both `old` and `new` must be valid, properly aligned pointers to live
/// [`TaskContext`] structures, and `new.sp` must point to a valid 16-byte-aligned stack.
#[inline(always)]
pub unsafe fn switch_context(old: *mut TaskContext, new: *const TaskContext) {
    // SAFETY: The caller supplies valid saved contexts for the switch.
    unsafe { __rusnux_switch_context(old, new) };
}

core::arch::global_asm!(
    ".section .text, \"ax\", %progbits",
    ".global __rusnux_switch_context",
    ".balign 4",
    "__rusnux_switch_context:",
    // Save callee-saved GPRs, SP, and TPIDR_EL0 into *x0 (old).
    "    stp x19, x20, [x0, #0]",
    "    stp x21, x22, [x0, #16]",
    "    stp x23, x24, [x0, #32]",
    "    stp x25, x26, [x0, #48]",
    "    stp x27, x28, [x0, #64]",
    "    stp x29, x30, [x0, #80]",
    "    mov x9, sp",
    "    mrs x10, tpidr_el0",
    "    stp x9, x10, [x0, #96]",

    // Restore callee-saved GPRs, SP, and TPIDR_EL0 from *x1 (new).
    "    ldp x19, x20, [x1, #0]",
    "    ldp x21, x22, [x1, #16]",
    "    ldp x23, x24, [x1, #32]",
    "    ldp x25, x26, [x1, #48]",
    "    ldp x27, x28, [x1, #64]",
    "    ldp x29, x30, [x1, #80]",
    "    ldp x9, x10, [x1, #96]",
    "    mov sp, x9",
    "    msr tpidr_el0, x10",
    "    ret",
);
