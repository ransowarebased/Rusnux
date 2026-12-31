//! AArch64 2 KiB-aligned exception vector table and Rust trap dispatch.
//!
//! Covers all 16 vector entries (SP0 / SPx / Lower64 / Lower32 × Sync / IRQ /
//! FIQ / SError). Saves a full 816-byte [`TrapFrame`] onto the stack, calls
//! into registered Rust handlers (with a dedicated hook for AArch64 `SVC`
//! where `ESR.EC == 0x15`), restores the frame, and executes `eret`.

use core::sync::atomic::{AtomicPtr, Ordering};
pub use rusnux_asm_generic::exceptions::CloneArgs;

/// Exception Class for `SVC` instruction execution in AArch64 state.
pub const EC_SVC_AARCH64: u8 = 0x15;
/// Exception Class for unknown reason.
pub const EC_UNKNOWN: u8 = 0x00;
/// Exception Class for trapped SVE/SIMD/FP access.
pub const EC_FP_SIMD: u8 = 0x07;
/// Instruction abort from a lower exception level.
pub const EC_IABT_LOWER: u8 = 0x20;
/// Instruction abort taken without a change in exception level.
pub const EC_IABT_CUR: u8 = 0x21;
/// PC alignment fault.
pub const EC_PC_ALIGN: u8 = 0x22;
/// Data abort from a lower exception level.
pub const EC_DABT_LOWER: u8 = 0x24;
/// Data abort taken without a change in exception level.
pub const EC_DABT_CUR: u8 = 0x25;
/// SP alignment fault.
pub const EC_SP_ALIGN: u8 = 0x26;
/// `BRK` instruction execution in AArch64 state.
pub const EC_BRK_AARCH64: u8 = 0x3c;

/// Source slot (0..=15) of an AArch64 exception vector entry.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionSource {
    /// Synchronous exception from the current EL using `SP_EL0`.
    CurSp0Sync = 0,
    /// IRQ exception from the current EL using `SP_EL0`.
    CurSp0Irq = 1,
    /// FIQ exception from the current EL using `SP_EL0`.
    CurSp0Fiq = 2,
    /// SError exception from the current EL using `SP_EL0`.
    CurSp0SError = 3,
    /// Synchronous exception from the current EL using `SP_ELx`.
    CurSpxSync = 4,
    /// IRQ exception from the current EL using `SP_ELx`.
    CurSpxIrq = 5,
    /// FIQ exception from the current EL using `SP_ELx`.
    CurSpxFiq = 6,
    /// SError exception from the current EL using `SP_ELx`.
    CurSpxSError = 7,
    /// Synchronous exception from a lower EL executing in AArch64 state.
    Lower64Sync = 8,
    /// IRQ exception from a lower EL executing in AArch64 state.
    Lower64Irq = 9,
    /// FIQ exception from a lower EL executing in AArch64 state.
    Lower64Fiq = 10,
    /// SError exception from a lower EL executing in AArch64 state.
    Lower64SError = 11,
    /// Synchronous exception from a lower EL executing in AArch32 state.
    Lower32Sync = 12,
    /// IRQ exception from a lower EL executing in AArch32 state.
    Lower32Irq = 13,
    /// FIQ exception from a lower EL executing in AArch32 state.
    Lower32Fiq = 14,
    /// SError exception from a lower EL executing in AArch32 state.
    Lower32SError = 15,
}

impl ExceptionSource {
    /// Converts a raw vector slot index (masked to `0..=15`) into an [`ExceptionSource`].
    pub const fn from_u32(v: u32) -> Self {
        match v & 0x0f {
            0 => Self::CurSp0Sync,
            1 => Self::CurSp0Irq,
            2 => Self::CurSp0Fiq,
            3 => Self::CurSp0SError,
            4 => Self::CurSpxSync,
            5 => Self::CurSpxIrq,
            6 => Self::CurSpxFiq,
            7 => Self::CurSpxSError,
            8 => Self::Lower64Sync,
            9 => Self::Lower64Irq,
            10 => Self::Lower64Fiq,
            11 => Self::Lower64SError,
            12 => Self::Lower32Sync,
            13 => Self::Lower32Irq,
            14 => Self::Lower32Fiq,
            _ => Self::Lower32SError,
        }
    }

    /// Returns `true` if this vector slot represents a synchronous exception.
    pub const fn is_sync(self) -> bool {
        matches!(
            self,
            Self::CurSp0Sync | Self::CurSpxSync | Self::Lower64Sync | Self::Lower32Sync
        )
    }

    /// Returns `true` if this vector slot represents an IRQ exception.
    pub const fn is_irq(self) -> bool {
        matches!(
            self,
            Self::CurSp0Irq | Self::CurSpxIrq | Self::Lower64Irq | Self::Lower32Irq
        )
    }

    /// Returns `true` if this vector slot represents an FIQ exception.
    pub const fn is_fiq(self) -> bool {
        matches!(
            self,
            Self::CurSp0Fiq | Self::CurSpxFiq | Self::Lower64Fiq | Self::Lower32Fiq
        )
    }

    /// Returns `true` if this vector slot represents an SError exception.
    pub const fn is_serror(self) -> bool {
        matches!(
            self,
            Self::CurSp0SError | Self::CurSpxSError | Self::Lower64SError | Self::Lower32SError
        )
    }
}

/// Full saved register context pushed on the stack by `exception_vectors`.
///
/// The first 288 bytes hold integer and system registers, followed by FP/SIMD state.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TrapFrame {
    /// General-purpose registers `x0`..`x30` (`x[30]` is `lr`).
    pub x: [u64; 31],
    /// Saved `SP_EL0`.
    pub sp_el0: u64,
    /// Saved `ELR_EL1` (or `ELR_EL2` when taken at EL2).
    pub elr: u64,
    /// Saved `SPSR_EL1` (or `SPSR_EL2` when taken at EL2).
    pub spsr: u64,
    /// Saved `ESR_EL1` (or `ESR_EL2` when taken at EL2).
    pub esr: u64,
    /// Saved `FAR_EL1` (or `FAR_EL2` when taken at EL2).
    pub far: u64,
    /// SIMD/FP registers q0..q31, preserved across syscalls and child switches.
    pub q: [u128; 32],
    /// Floating-point control register.
    pub fpcr: u64,
    /// Floating-point status register.
    pub fpsr: u64,
}

const _: () = assert!(core::mem::size_of::<TrapFrame>() == 816);
const _: () = assert!(core::mem::offset_of!(TrapFrame,q) == 288);
const _: () = assert!(core::mem::offset_of!(TrapFrame,fpcr) == 800);


impl TrapFrame {
    /// Creates an empty frame for a userspace task.
    pub const fn empty_user() -> Self {
        Self {
            x: [0; 31],
            sp_el0: 0,
            elr: 0,
            spsr: crate::usermode::SPSR_EL0T_MASKED,
            esr: 0,
            far: 0,
            q: [0; 32],
            fpcr: 0,
            fpsr: 0,
        }
    }

    /// Prepares a successful `exec` to enter the new userspace image.
    pub fn reset_for_exec(&mut self, entry: u64, stack_top: u64, preempt: bool) {
        self.x.fill(0);
        self.q.fill(0);
        self.fpcr = 0;
        self.fpsr = 0;
        self.elr = entry;
        self.sp_el0 = stack_top;
        self.spsr = if preempt {
            crate::usermode::SPSR_EL0T_IRQ_UNMASKED
        } else {
            crate::usermode::SPSR_EL0T_MASKED
        };
    }

    /// Returns the saved userspace stack pointer.
    pub const fn user_stack_pointer(&self) -> usize {
        self.sp_el0 as usize
    }

    /// Updates the stack pointer used when returning to userspace.
    pub fn set_user_stack_pointer(&mut self, stack_top: usize) {
        self.sp_el0 = stack_top as u64;
    }

    /// Returns the saved userspace instruction pointer (`ELR_EL1`).
    pub const fn instruction_pointer(&self) -> u64 {
        self.elr
    }

    /// Updates the instruction pointer (`ELR_EL1`) used when returning to userspace.
    pub fn set_instruction_pointer(&mut self, pc: u64) {
        self.elr = pc;
    }

    /// Masks IRQ delivery after restoring this frame.
    pub fn mask_return_irq(&mut self) {
        self.spsr |= crate::irqflags::daif::I;
    }

    /// Reads the syscall return value from the frame.
    pub const fn return_val(&self) -> isize {
        (self.x[0] as usize).cast_signed()
    }

    /// Captures the state needed to retry the current system call.
    pub const fn syscall_restart(&self) -> SyscallRestart {
        SyscallRestart {
            arg0: self.x[0],
            pc: self.elr.wrapping_sub(4),
        }
    }

    /// Exception Class (`ESR[31:26]`).
    #[inline(always)]
    pub const fn ec(&self) -> u8 {
        ((self.esr >> 26) & 0x3f) as u8
    }

    /// Instruction Specific Syndrome (`ESR[24:0]`).
    #[inline(always)]
    pub const fn iss(&self) -> u32 {
        (self.esr & 0x01ff_ffff) as u32
    }

    /// Instruction length bit (`ESR[25]`: true = 32-bit, false = 16-bit).
    #[inline(always)]
    pub const fn il(&self) -> bool {
        ((self.esr >> 25) & 1) != 0
    }

    /// True if this trap was caused by an AArch64 `SVC` instruction.
    #[inline(always)]
    pub const fn is_svc_aarch64(&self) -> bool {
        self.ec() == EC_SVC_AARCH64
    }

    /// Linux/AArch64 syscall number (`x8`).
    #[inline(always)]
    pub const fn svc_nr(&self) -> usize {
        self.syscall_number()
    }

    /// Reads the syscall number from the frame.
    #[inline(always)]
    pub const fn syscall_number(&self) -> usize {
        self.x[8] as usize
    }

    /// Linux/AArch64 syscall arguments (`x0..x5`).
    #[inline(always)]
    pub const fn svc_args(&self) -> [usize; 6] {
        self.syscall_args()
    }

    /// Reads the syscall arguments from the frame.
    #[inline(always)]
    pub const fn syscall_args(&self) -> [usize; 6] {
        [
            self.x[0] as usize,
            self.x[1] as usize,
            self.x[2] as usize,
            self.x[3] as usize,
            self.x[4] as usize,
            self.x[5] as usize,
        ]
    }

    /// Decodes the AArch64 `clone` order, where TLS precedes the child TID address.
    pub const fn clone_args(&self) -> CloneArgs {
        let [flags, stack, parent_tid, tls, child_tid, _] = self.syscall_args();
        CloneArgs {
            flags,
            stack,
            parent_tid,
            child_tid,
            tls,
        }
    }

    /// Writes a syscall return value into `x0`.
    #[inline(always)]
    pub fn set_return_val(&mut self, val: isize) {
        self.x[0] = val.cast_unsigned() as u64;
    }
}

/// State needed to restart a syscall after blocking.
#[derive(Clone, Copy, Default)]
pub struct SyscallRestart {
    arg0: u64,
    pc: u64,
}

impl SyscallRestart {
    /// Restores the first argument and resumes at the syscall instruction.
    pub fn restore(self, frame: &mut TrapFrame) {
        frame.x[0] = self.arg0;
        frame.elr = self.pc;
    }
}

/// Callback signature for generic synchronous, IRQ, FIQ, and SError traps.
pub type TrapHandler = fn(&mut TrapFrame, ExceptionSource);
/// Callback signature for AArch64 `SVC` (`EC == 0x15`) syscall dispatch.
pub type SvcHandler = fn(&mut TrapFrame) -> isize;

static SYNC_HANDLER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static IRQ_HANDLER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static FIQ_HANDLER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static SERROR_HANDLER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
static SVC_HANDLER: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Registers the handler invoked for synchronous traps (excluding handled AArch64 `SVC`).
#[inline]
pub fn register_sync_handler(handler: TrapHandler) {
    SYNC_HANDLER.store(handler as *mut (), Ordering::Release);
}

/// Registers the handler invoked for IRQ exceptions.
#[inline]
pub fn register_irq_handler(handler: TrapHandler) {
    IRQ_HANDLER.store(handler as *mut (), Ordering::Release);
}

/// Registers the handler invoked for FIQ exceptions.
#[inline]
pub fn register_fiq_handler(handler: TrapHandler) {
    FIQ_HANDLER.store(handler as *mut (), Ordering::Release);
}

/// Registers the handler invoked for SError (asynchronous abort) exceptions.
#[inline]
pub fn register_serror_handler(handler: TrapHandler) {
    SERROR_HANDLER.store(handler as *mut (), Ordering::Release);
}

/// Registers the syscall dispatcher invoked for AArch64 `SVC` (`EC == 0x15`) traps.
#[inline]
pub fn register_svc_handler(handler: SvcHandler) {
    SVC_HANDLER.store(handler as *mut (), Ordering::Release);
}

/// Installs the built-in 2 KiB-aligned `exception_vectors` at the current EL.
pub fn install_vectors() {
    extern "C" {
        static exception_vectors: u8;
    }
    let addr = core::ptr::addr_of!(exception_vectors) as usize;
    if crate::sysreg::current_el() == 2 {
        // SAFETY: `exception_vectors` is aligned to 2048 bytes in `.text.vectors`,
        // and we confirmed execution is currently at EL2.
        unsafe { crate::sysreg::write_vbar_el2(addr) };
    } else {
        // SAFETY: `exception_vectors` is aligned to 2048 bytes in `.text.vectors`;
        // assumes execution is at EL1 (not EL0/EL3).
        unsafe { crate::sysreg::write_vbar_el1(addr) };
    }
}

/// Invokes a registered [`TrapHandler`] stored in `slot`, returning `false` if unset.
///
/// # Safety
/// If non-null, the pointer in `slot` must have been stored from a valid
/// [`TrapHandler`] function pointer (as enforced by `register_*_handler`).
#[inline]
unsafe fn call_trap_handler(slot: &AtomicPtr<()>, frame: &mut TrapFrame, src: ExceptionSource) -> bool {
    let ptr = slot.load(Ordering::Acquire);
    if ptr.is_null() {
        return false;
    }
    // SAFETY: Caller guarantees `slot` only holds registered `TrapHandler` pointers.
    let handler: TrapHandler = unsafe { core::mem::transmute(ptr) };
    handler(frame, src);
    true
}

/// Central Rust exception dispatcher called by the assembly vector stub.
#[no_mangle]
pub extern "C" fn __rusnux_exception_dispatch(frame: &mut TrapFrame, source: u32) {
    let src = ExceptionSource::from_u32(source);
    match src {
        ExceptionSource::CurSp0Sync
        | ExceptionSource::CurSpxSync
        | ExceptionSource::Lower64Sync
        | ExceptionSource::Lower32Sync => {
            if src == ExceptionSource::Lower64Sync && frame.is_svc_aarch64() {
                let svc_ptr = SVC_HANDLER.load(Ordering::Acquire);
                if !svc_ptr.is_null() {
                    // SAFETY: Only `register_svc_handler` writes to `SVC_HANDLER`,
                    // guaranteeing a valid `SvcHandler` function pointer.
                    let svc: SvcHandler = unsafe { core::mem::transmute(svc_ptr) };
                    let ret = svc(frame);
                    frame.set_return_val(ret);
                    return;
                }
            }
            // SAFETY: Only `register_sync_handler` writes `TrapHandler` pointers into `SYNC_HANDLER`.
            if !unsafe { call_trap_handler(&SYNC_HANDLER, frame, src) } {
                crate::boot::park_cpu();
            }
        }
        ExceptionSource::CurSp0Irq
        | ExceptionSource::CurSpxIrq
        | ExceptionSource::Lower64Irq
        | ExceptionSource::Lower32Irq => {
            // SAFETY: Only `register_irq_handler` writes `TrapHandler` pointers into `IRQ_HANDLER`.
            let _ = unsafe { call_trap_handler(&IRQ_HANDLER, frame, src) };
        }
        ExceptionSource::CurSp0Fiq
        | ExceptionSource::CurSpxFiq
        | ExceptionSource::Lower64Fiq
        | ExceptionSource::Lower32Fiq => {
            // SAFETY: Only `register_fiq_handler` writes `TrapHandler` pointers into `FIQ_HANDLER`.
            let _ = unsafe { call_trap_handler(&FIQ_HANDLER, frame, src) };
        }
        ExceptionSource::CurSp0SError
        | ExceptionSource::CurSpxSError
        | ExceptionSource::Lower64SError
        | ExceptionSource::Lower32SError => {
            // SAFETY: Only `register_serror_handler` writes `TrapHandler` pointers into `SERROR_HANDLER`.
            if !unsafe { call_trap_handler(&SERROR_HANDLER, frame, src) } {
                crate::boot::park_cpu();
            }
        }
    }
}

core::arch::global_asm!(
    ".section .text.vectors, \"ax\", %progbits",
    ".balign 2048",
    ".global exception_vectors",
    "exception_vectors:",

    // Each vector slot is aligned to 128 bytes (0x80).
    // Current EL with SP0
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #0",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #1",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #2",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #3",
    "    b .Ltrap_save_rest",

    // Current EL with SPx
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #4",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #5",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #6",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #7",
    "    b .Ltrap_save_rest",

    // Lower EL using AArch64
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #8",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #9",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #10",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #11",
    "    b .Ltrap_save_rest",

    // Lower EL using AArch32
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #12",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #13",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #14",
    "    b .Ltrap_save_rest",
    ".balign 128",
    "    sub sp, sp, #816",
    "    stp x0, x1, [sp, #0]",
    "    mov x1, #15",
    "    b .Ltrap_save_rest",

    ".Ltrap_save_rest:",
    "    stp x2, x3, [sp, #16]",
    "    stp x4, x5, [sp, #32]",
    "    stp x6, x7, [sp, #48]",
    "    stp x8, x9, [sp, #64]",
    "    stp x10, x11, [sp, #80]",
    "    stp x12, x13, [sp, #96]",
    "    stp x14, x15, [sp, #112]",
    "    stp x16, x17, [sp, #128]",
    "    stp x18, x19, [sp, #144]",
    "    stp x20, x21, [sp, #160]",
    "    stp x22, x23, [sp, #176]",
    "    stp x24, x25, [sp, #192]",
    "    stp x26, x27, [sp, #208]",
    "    stp x28, x29, [sp, #224]",
    "    mrs x2, sp_el0",
    "    stp x30, x2, [sp, #240]",

    // Save ELR/SPSR/ESR/FAR from EL2 if running at EL2, else EL1.
    "    mrs x2, CurrentEL",
    "    lsr x2, x2, #2",
    "    and x2, x2, #3",
    "    cmp x2, #2",
    "    b.eq .Ltrap_read_el2",
    "    mrs x2, elr_el1",
    "    mrs x3, spsr_el1",
    "    mrs x4, esr_el1",
    "    mrs x5, far_el1",
    "    b .Ltrap_store_sys",
    ".Ltrap_read_el2:",
    "    mrs x2, elr_el2",
    "    mrs x3, spsr_el2",
    "    mrs x4, esr_el2",
    "    mrs x5, far_el2",
    ".Ltrap_store_sys:",
    "    stp x2, x3, [sp, #256]",
    "    stp x4, x5, [sp, #272]",

    "    stp q0, q1, [sp, #288]",
    "    stp q2, q3, [sp, #320]",
    "    stp q4, q5, [sp, #352]",
    "    stp q6, q7, [sp, #384]",
    "    stp q8, q9, [sp, #416]",
    "    stp q10, q11, [sp, #448]",
    "    stp q12, q13, [sp, #480]",
    "    stp q14, q15, [sp, #512]",
    "    stp q16, q17, [sp, #544]",
    "    stp q18, q19, [sp, #576]",
    "    stp q20, q21, [sp, #608]",
    "    stp q22, q23, [sp, #640]",
    "    stp q24, q25, [sp, #672]",
    "    stp q26, q27, [sp, #704]",
    "    stp q28, q29, [sp, #736]",
    "    stp q30, q31, [sp, #768]",
    "    mrs x2, fpcr",
    "    mrs x3, fpsr",
    "    str x2, [sp, #800]",
    "    str x3, [sp, #808]",
    "    mov x0, sp",
    "    bl __rusnux_exception_dispatch",
    "    ldr x2, [sp, #800]",
    "    ldr x3, [sp, #808]",
    "    msr fpcr, x2",
    "    msr fpsr, x3",
    "    ldp q0, q1, [sp, #288]",
    "    ldp q2, q3, [sp, #320]",
    "    ldp q4, q5, [sp, #352]",
    "    ldp q6, q7, [sp, #384]",
    "    ldp q8, q9, [sp, #416]",
    "    ldp q10, q11, [sp, #448]",
    "    ldp q12, q13, [sp, #480]",
    "    ldp q14, q15, [sp, #512]",
    "    ldp q16, q17, [sp, #544]",
    "    ldp q18, q19, [sp, #576]",
    "    ldp q20, q21, [sp, #608]",
    "    ldp q22, q23, [sp, #640]",
    "    ldp q24, q25, [sp, #672]",
    "    ldp q26, q27, [sp, #704]",
    "    ldp q28, q29, [sp, #736]",
    "    ldp q30, q31, [sp, #768]",

    // Restore ELR/SPSR (may have been updated by handler).
    "    ldp x2, x3, [sp, #256]",
    "    mrs x4, CurrentEL",
    "    lsr x4, x4, #2",
    "    and x4, x4, #3",
    "    cmp x4, #2",
    "    b.eq .Ltrap_write_el2",
    "    msr elr_el1, x2",
    "    msr spsr_el1, x3",
    "    b .Ltrap_restore_gprs",
    ".Ltrap_write_el2:",
    "    msr elr_el2, x2",
    "    msr spsr_el2, x3",
    ".Ltrap_restore_gprs:",
    "    ldp x30, x2, [sp, #240]",
    "    msr sp_el0, x2",
    "    ldp x28, x29, [sp, #224]",
    "    ldp x26, x27, [sp, #208]",
    "    ldp x24, x25, [sp, #192]",
    "    ldp x22, x23, [sp, #176]",
    "    ldp x20, x21, [sp, #160]",
    "    ldp x18, x19, [sp, #144]",
    "    ldp x16, x17, [sp, #128]",
    "    ldp x14, x15, [sp, #112]",
    "    ldp x12, x13, [sp, #96]",
    "    ldp x10, x11, [sp, #80]",
    "    ldp x8, x9, [sp, #64]",
    "    ldp x6, x7, [sp, #48]",
    "    ldp x4, x5, [sp, #32]",
    "    ldp x2, x3, [sp, #16]",
    "    ldp x0, x1, [sp, #0]",
    "    add sp, sp, #816",
    "    eret",
);
