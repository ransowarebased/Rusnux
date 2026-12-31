//! x86-64 trap frame (`struct pt_regs`), syscall register convention and the
//! register half of the signal ABI (`struct sigcontext_64`).
//!
//! The method surface matches `rusnux_asm_generic::exceptions`, which is all the
//! core kernel uses. Entry code must fill the frame as follows:
//! - on `SYSCALL`: `orig_rax = rax = nr`, `rip = rcx`, `eflags = r11`;
//! - on exceptions and interrupts: `orig_rax = NO_SYSCALL`, plus `trap_nr`,
//!   `error_code` and `cr2`;
//! - always: `FXSAVE64` into `fx`, and return with `IRETQ` (`SYSRET` cannot
//!   restore `rcx`/`r11` after `execve` or `rt_sigreturn`).

use core::mem::{offset_of, size_of};

pub use rusnux_asm_generic::exceptions::{install_vectors, CloneArgs, ExceptionSource};

/// Ring-3 64-bit code selector (GDT entry 4, RPL 3).
pub const USER_CS: u64 = 0x23;
/// Ring-3 data/stack selector (GDT entry 3, RPL 3).
pub const USER_SS: u64 = 0x1b;
/// `orig_rax` value of a frame that was not entered through a system call.
pub const NO_SYSCALL: u64 = u64::MAX;
/// `trap_nr` value of a frame that carries no fault description.
pub const NO_TRAP: u64 = u64::MAX;

const EFLAGS_FIXED: u64 = 1 << 1;
const EFLAGS_TF: u64 = 1 << 8;
const EFLAGS_IF: u64 = 1 << 9;
const EFLAGS_DF: u64 = 1 << 10;
const EFLAGS_RF: u64 = 1 << 16;
/// `EFLAGS` bits `rt_sigreturn` takes from user memory (Linux `FIX_EFLAGS`):
/// CF, PF, AF, ZF, SF, TF, DF, OF, RF and AC. IF, IOPL and NT stay kernel-owned.
const EFLAGS_USER: u64 = 0x0005_0dd5;

/// MXCSR bits that are valid when the CPU reports no `MXCSR_MASK`.
const MXCSR_DEFAULT_MASK: u32 = 0xffbf;
/// Start of the reserved and software-defined tail of an `FXSAVE` image.
const FX_RESERVED: usize = 416;

/// Bytes below `rsp` that the x86-64 psABI lets leaf functions use.
const RED_ZONE: u64 = 128;

const SIGILL: u32 = 4;
const SIGTRAP: u32 = 5;
const SIGBUS: u32 = 7;
const SIGFPE: u32 = 8;
const SIGSEGV: u32 = 11;
const SIGSYS: u32 = 31;

const TRAP_DE: u64 = 0;
const TRAP_DB: u64 = 1;
const TRAP_BP: u64 = 3;
const TRAP_UD: u64 = 6;
const TRAP_SS: u64 = 12;
const TRAP_GP: u64 = 13;
const TRAP_PF: u64 = 14;
const TRAP_MF: u64 = 16;
const TRAP_AC: u64 = 17;
const TRAP_XM: u64 = 19;
/// Vectors below this are CPU exceptions.
const TRAP_EXCEPTIONS: u64 = 32;

const SI_USER: i32 = 0;
const SI_KERNEL: i32 = 0x80;
const SYS_SECCOMP: i32 = 1;
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;
const BUS_ADRALN: i32 = 1;
const ILL_ILLOPN: i32 = 2;
const TRAP_BRKPT: i32 = 1;
const FPE_INTDIV: i32 = 1;
const FPE_FLTUNK: i32 = 14;

/// 512-byte `FXSAVE64` image (x87, MMX and SSE state).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FxState(pub [u8; 512]);

impl FxState {
    /// The `FNINIT` state: all exceptions masked, registers empty and zero.
    pub const fn new() -> Self {
        let mut image = [0; 512];
        // FCW = 0x037f, MXCSR = 0x1f80.
        image[0] = 0x7f;
        image[1] = 0x03;
        image[24] = 0x80;
        image[25] = 0x1f;
        Self(image)
    }

    fn word(&self, at: usize) -> u32 {
        u32::from_le_bytes([self.0[at], self.0[at + 1], self.0[at + 2], self.0[at + 3]])
    }

    fn set_word(&mut self, at: usize, value: u32) {
        self.0[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
}

impl Default for FxState {
    fn default() -> Self {
        Self::new()
    }
}

/// Saved userspace registers: Linux x86-64 `pt_regs` order, then the fault
/// description and the FPU/SSE state.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct TrapFrame {
    /// `r15`.
    pub r15: u64,
    /// `r14`.
    pub r14: u64,
    /// `r13`.
    pub r13: u64,
    /// `r12`.
    pub r12: u64,
    /// `rbp`.
    pub rbp: u64,
    /// `rbx`.
    pub rbx: u64,
    /// `r11`.
    pub r11: u64,
    /// `r10` (system call argument 3).
    pub r10: u64,
    /// `r9` (system call argument 5).
    pub r9: u64,
    /// `r8` (system call argument 4).
    pub r8: u64,
    /// `rax` (system call return value).
    pub rax: u64,
    /// `rcx`.
    pub rcx: u64,
    /// `rdx` (system call argument 2).
    pub rdx: u64,
    /// `rsi` (system call argument 1).
    pub rsi: u64,
    /// `rdi` (system call argument 0).
    pub rdi: u64,
    /// System call number, or [`NO_SYSCALL`].
    pub orig_rax: u64,
    /// Instruction pointer.
    pub rip: u64,
    /// Code segment selector.
    pub cs: u64,
    /// `RFLAGS`.
    pub eflags: u64,
    /// Stack pointer.
    pub rsp: u64,
    /// Stack segment selector.
    pub ss: u64,
    /// Exception or interrupt vector of the entry, or [`NO_TRAP`].
    pub trap_nr: u64,
    /// CPU error code of the exception.
    pub error_code: u64,
    /// Faulting address of a page fault.
    pub cr2: u64,
    /// x87/SSE state.
    pub fx: FxState,
}

impl Default for TrapFrame {
    fn default() -> Self {
        Self::empty_user()
    }
}

impl TrapFrame {
    /// Creates an empty frame for a userspace task, with interrupts masked.
    pub const fn empty_user() -> Self {
        Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            rbp: 0,
            rbx: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rax: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            orig_rax: NO_SYSCALL,
            rip: 0,
            cs: USER_CS,
            eflags: EFLAGS_FIXED,
            rsp: 0,
            ss: USER_SS,
            trap_nr: NO_TRAP,
            error_code: 0,
            cr2: 0,
            fx: FxState::new(),
        }
    }

    /// Prepares a successful `exec` to enter the new userspace image.
    pub fn reset_for_exec(&mut self, entry: u64, stack_top: u64, preempt: bool) {
        *self = Self::empty_user();
        self.rip = entry;
        self.rsp = stack_top;
        if preempt {
            self.eflags |= EFLAGS_IF;
        }
    }

    /// Returns the saved userspace stack pointer.
    pub const fn user_stack_pointer(&self) -> usize {
        self.rsp as usize
    }

    /// Updates the stack pointer used when returning to userspace.
    pub fn set_user_stack_pointer(&mut self, stack_top: usize) {
        self.rsp = stack_top as u64;
    }

    /// Returns the saved userspace instruction pointer (`RIP`).
    pub const fn instruction_pointer(&self) -> u64 {
        self.rip
    }

    /// Updates the instruction pointer (`RIP`) used when returning to userspace.
    pub fn set_instruction_pointer(&mut self, pc: u64) {
        self.rip = pc;
    }

    /// Masks IRQ delivery after restoring this frame.
    pub fn mask_return_irq(&mut self) {
        self.eflags &= !EFLAGS_IF;
    }

    /// Reads the syscall return value from the frame.
    pub const fn return_val(&self) -> isize {
        (self.rax as usize).cast_signed()
    }

    /// Captures the state needed to retry the emulated system call.
    pub const fn syscall_restart(&self) -> SyscallRestart {
        SyscallRestart {
            nr: self.orig_rax,
            // `syscall` is two bytes long (`0f 05`).
            pc: self.rip.wrapping_sub(2),
        }
    }

    /// Returns the syscall number.
    #[inline]
    pub const fn svc_nr(&self) -> usize {
        self.syscall_number()
    }

    /// Reads the syscall number from the frame (`orig_rax`).
    #[inline]
    pub const fn syscall_number(&self) -> usize {
        self.orig_rax as usize
    }

    /// Returns the syscall arguments.
    #[inline]
    pub fn svc_args(&self) -> [usize; 6] {
        self.syscall_args()
    }

    /// Reads `rdi, rsi, rdx, r10, r8, r9`.
    #[inline]
    pub const fn syscall_args(&self) -> [usize; 6] {
        [
            self.rdi as usize,
            self.rsi as usize,
            self.rdx as usize,
            self.r10 as usize,
            self.r8 as usize,
            self.r9 as usize,
        ]
    }

    /// Decodes legacy `clone` arguments in the x86-64 order, where `child_tid`
    /// comes before `tls`.
    pub const fn clone_args(&self) -> CloneArgs {
        let [flags, stack, parent_tid, child_tid, tls, _] = self.syscall_args();
        CloneArgs {
            flags,
            stack,
            parent_tid,
            child_tid,
            tls,
        }
    }

    /// Writes the syscall return value into `rax`.
    #[inline]
    pub fn set_return_val(&mut self, val: isize) {
        self.rax = val.cast_unsigned() as u64;
    }

    fn is_exception(&self) -> bool {
        self.orig_rax == NO_SYSCALL && self.trap_nr < TRAP_EXCEPTIONS
    }

    /// Derives `(si_code, si_addr)` for delivering `sig` from this frame.
    /// Signals raised by a system call (such as `kill`) do not expose the
    /// description of an earlier fault.
    pub fn signal_fault_info(&self, sig: u32) -> (i32, u64) {
        if sig == SIGSYS && self.orig_rax != NO_SYSCALL {
            return (SYS_SECCOMP, self.rip);
        }
        if !self.is_exception() {
            return (SI_USER, 0);
        }
        match (sig, self.trap_nr) {
            // Bit 0 of the page fault error code: the page was present.
            (SIGSEGV, TRAP_PF) if self.error_code & 1 != 0 => (SEGV_ACCERR, self.cr2),
            (SIGSEGV, TRAP_PF) => (SEGV_MAPERR, self.cr2),
            (SIGSEGV, TRAP_GP) | (SIGBUS, TRAP_SS) | (SIGTRAP, TRAP_BP) => (SI_KERNEL, 0),
            (SIGBUS, TRAP_AC) => (BUS_ADRALN, 0),
            (SIGILL, TRAP_UD) => (ILL_ILLOPN, self.rip),
            (SIGFPE, TRAP_DE) => (FPE_INTDIV, self.rip),
            (SIGFPE, TRAP_MF | TRAP_XM) => (FPE_FLTUNK, self.rip),
            (SIGTRAP, TRAP_DB) => (TRAP_BRKPT, self.rip),
            _ => (SI_USER, 0),
        }
    }

    /// Returns the `FXSAVE` image to publish in a signal frame, without the
    /// bytes the CPU does not write.
    pub fn user_fpstate(&self) -> FxState {
        let mut fx = self.fx;
        fx.0[FX_RESERVED..].fill(0);
        fx
    }

    /// Snapshots the registers into a user `sigcontext`.
    pub fn sigcontext(&self, oldmask: u64, fpstate: u64) -> SigContext {
        let fault = self.is_exception();
        SigContext {
            r8: self.r8,
            r9: self.r9,
            r10: self.r10,
            r11: self.r11,
            r12: self.r12,
            r13: self.r13,
            r14: self.r14,
            r15: self.r15,
            rdi: self.rdi,
            rsi: self.rsi,
            rbp: self.rbp,
            rbx: self.rbx,
            rdx: self.rdx,
            rax: self.rax,
            rcx: self.rcx,
            rsp: self.rsp,
            rip: self.rip,
            eflags: self.eflags,
            cs: self.cs as u16,
            gs: 0,
            fs: 0,
            ss: self.ss as u16,
            err: if fault { self.error_code } else { 0 },
            trapno: if fault { self.trap_nr } else { 0 },
            oldmask,
            cr2: if fault && self.trap_nr == TRAP_PF {
                self.cr2
            } else {
                0
            },
            fpstate,
            reserved1: [0; 8],
        }
    }

    /// Redirects this frame to a signal handler whose frame starts at `sp`,
    /// with `args` in `rdi, rsi, rdx` and a clean FPU state.
    pub fn enter_signal_handler(&mut self, handler: u64, sp: u64, args: [u64; 3]) {
        [self.rdi, self.rsi, self.rdx] = args;
        self.rax = 0;
        self.orig_rax = NO_SYSCALL;
        self.trap_nr = NO_TRAP;
        self.rip = handler;
        self.rsp = sp;
        self.cs = USER_CS;
        self.ss = USER_SS;
        self.eflags &= !(EFLAGS_DF | EFLAGS_RF | EFLAGS_TF);
        self.fx = FxState::new();
    }

    /// Restores a user-supplied `sigcontext`. `fx` is the image `sc.fpstate`
    /// pointed to, or `None` to reset the FPU.
    ///
    /// Selectors and privileged `EFLAGS` bits are never taken from user memory,
    /// and reserved MXCSR bits (which make `FXRSTOR` fault) are cleared.
    /// Returns `false`, leaving the frame untouched, if `rip` or `rsp` is not a
    /// user address.
    #[must_use]
    pub fn restore_sigcontext(&mut self, sc: &SigContext, fx: Option<&FxState>) -> bool {
        let limit = crate::mmu::USER_VA_LIMIT as u64;
        if sc.rip >= limit || sc.rsp >= limit {
            return false;
        }
        let mxcsr_mask = match self.fx.word(28) & 0xffff {
            0 => MXCSR_DEFAULT_MASK,
            mask => mask,
        };
        let mut next_fx = fx.copied().unwrap_or_default();
        next_fx.set_word(24, next_fx.word(24) & mxcsr_mask);
        next_fx.set_word(28, mxcsr_mask);
        next_fx.0[FX_RESERVED..].fill(0);

        self.r8 = sc.r8;
        self.r9 = sc.r9;
        self.r10 = sc.r10;
        self.r11 = sc.r11;
        self.r12 = sc.r12;
        self.r13 = sc.r13;
        self.r14 = sc.r14;
        self.r15 = sc.r15;
        self.rdi = sc.rdi;
        self.rsi = sc.rsi;
        self.rbp = sc.rbp;
        self.rbx = sc.rbx;
        self.rdx = sc.rdx;
        self.rax = sc.rax;
        self.rcx = sc.rcx;
        self.rsp = sc.rsp;
        self.rip = sc.rip;
        self.eflags = (self.eflags & !EFLAGS_USER) | (sc.eflags & EFLAGS_USER) | EFLAGS_FIXED;
        self.cs = USER_CS;
        self.ss = USER_SS;
        self.orig_rax = NO_SYSCALL;
        self.trap_nr = NO_TRAP;
        self.error_code = 0;
        self.cr2 = 0;
        self.fx = next_fx;
        true
    }
}

/// State needed to restart an emulated syscall after blocking.
#[derive(Clone, Copy, Default)]
pub struct SyscallRestart {
    nr: u64,
    pc: u64,
}

impl SyscallRestart {
    /// Reloads the syscall number and resumes at the `syscall` instruction.
    pub fn restore(self, frame: &mut TrapFrame) {
        frame.rax = self.nr;
        frame.orig_rax = self.nr;
        frame.rip = self.pc;
    }
}

/// Linux x86-64 `struct sigcontext_64` (the `uc_mcontext` of a signal frame).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigContext {
    /// `r8`.
    pub r8: u64,
    /// `r9`.
    pub r9: u64,
    /// `r10`.
    pub r10: u64,
    /// `r11`.
    pub r11: u64,
    /// `r12`.
    pub r12: u64,
    /// `r13`.
    pub r13: u64,
    /// `r14`.
    pub r14: u64,
    /// `r15`.
    pub r15: u64,
    /// `rdi`.
    pub rdi: u64,
    /// `rsi`.
    pub rsi: u64,
    /// `rbp`.
    pub rbp: u64,
    /// `rbx`.
    pub rbx: u64,
    /// `rdx`.
    pub rdx: u64,
    /// `rax`.
    pub rax: u64,
    /// `rcx`.
    pub rcx: u64,
    /// `rsp`.
    pub rsp: u64,
    /// `rip`.
    pub rip: u64,
    /// `RFLAGS`.
    pub eflags: u64,
    /// Code segment selector.
    pub cs: u16,
    /// `gs` selector (always zero).
    pub gs: u16,
    /// `fs` selector (always zero).
    pub fs: u16,
    /// Stack segment selector.
    pub ss: u16,
    /// CPU error code of the fault.
    pub err: u64,
    /// Exception vector of the fault.
    pub trapno: u64,
    /// First word of the blocked signal mask.
    pub oldmask: u64,
    /// Page fault address.
    pub cr2: u64,
    /// User address of the `FXSAVE` image, or zero.
    pub fpstate: u64,
    /// Reserved, zero.
    pub reserved1: [u64; 8],
}

/// Places a signal frame of `frame_bytes` below `sp`, skipping the red zone if
/// `sp` is the interrupted stack.
///
/// Returns `(frame, fpstate)`: `fpstate` is 64-byte aligned and `frame` leaves
/// `rsp % 16 == 8` on handler entry, as after a `call`.
pub fn signal_stack(sp: u64, red_zone: bool, frame_bytes: usize) -> Option<(u64, u64)> {
    let sp = if red_zone {
        sp.checked_sub(RED_ZONE)?
    } else {
        sp
    };
    let fpstate = sp.checked_sub(size_of::<FxState>() as u64)? & !63;
    let frame = (fpstate.checked_sub(frame_bytes as u64)? & !15).checked_sub(8)?;
    Some((frame, fpstate))
}

const _: () = {
    assert!(size_of::<FxState>() == 512);
    assert!(align_of::<FxState>() == 16);
    assert!(offset_of!(TrapFrame, r15) == 0);
    assert!(offset_of!(TrapFrame, r14) == 8);
    assert!(offset_of!(TrapFrame, r13) == 16);
    assert!(offset_of!(TrapFrame, r12) == 24);
    assert!(offset_of!(TrapFrame, rbp) == 32);
    assert!(offset_of!(TrapFrame, rbx) == 40);
    assert!(offset_of!(TrapFrame, r11) == 48);
    assert!(offset_of!(TrapFrame, r10) == 56);
    assert!(offset_of!(TrapFrame, r9) == 64);
    assert!(offset_of!(TrapFrame, r8) == 72);
    assert!(offset_of!(TrapFrame, rax) == 80);
    assert!(offset_of!(TrapFrame, rcx) == 88);
    assert!(offset_of!(TrapFrame, rdx) == 96);
    assert!(offset_of!(TrapFrame, rsi) == 104);
    assert!(offset_of!(TrapFrame, rdi) == 112);
    assert!(offset_of!(TrapFrame, orig_rax) == 120);
    assert!(offset_of!(TrapFrame, rip) == 128);
    assert!(offset_of!(TrapFrame, cs) == 136);
    assert!(offset_of!(TrapFrame, eflags) == 144);
    assert!(offset_of!(TrapFrame, rsp) == 152);
    assert!(offset_of!(TrapFrame, ss) == 160);
    assert!(offset_of!(TrapFrame, trap_nr) == 168);
    assert!(offset_of!(TrapFrame, error_code) == 176);
    assert!(offset_of!(TrapFrame, cr2) == 184);
    assert!(offset_of!(TrapFrame, fx) == 192);
    assert!(size_of::<TrapFrame>() == 704);

    assert!(offset_of!(SigContext, r8) == 0);
    assert!(offset_of!(SigContext, rdi) == 64);
    assert!(offset_of!(SigContext, rsi) == 72);
    assert!(offset_of!(SigContext, rbp) == 80);
    assert!(offset_of!(SigContext, rbx) == 88);
    assert!(offset_of!(SigContext, rdx) == 96);
    assert!(offset_of!(SigContext, rax) == 104);
    assert!(offset_of!(SigContext, rcx) == 112);
    assert!(offset_of!(SigContext, rsp) == 120);
    assert!(offset_of!(SigContext, rip) == 128);
    assert!(offset_of!(SigContext, eflags) == 136);
    assert!(offset_of!(SigContext, cs) == 144);
    assert!(offset_of!(SigContext, gs) == 146);
    assert!(offset_of!(SigContext, fs) == 148);
    assert!(offset_of!(SigContext, ss) == 150);
    assert!(offset_of!(SigContext, err) == 152);
    assert!(offset_of!(SigContext, trapno) == 160);
    assert!(offset_of!(SigContext, oldmask) == 168);
    assert!(offset_of!(SigContext, cr2) == 176);
    assert!(offset_of!(SigContext, fpstate) == 184);
    assert!(offset_of!(SigContext, reserved1) == 192);
    assert!(size_of::<SigContext>() == 256);
};

#[cfg(test)]
mod tests {
    use super::*;

    fn syscall_frame() -> TrapFrame {
        let mut frame = TrapFrame::empty_user();
        frame.orig_rax = 56;
        frame.rax = 56;
        [frame.rdi, frame.rsi, frame.rdx] = [1, 2, 3];
        [frame.r10, frame.r8, frame.r9] = [4, 5, 6];
        frame.rip = 0x40_1002;
        frame.rsp = 0x7fff_0000;
        frame.eflags = 0x246;
        frame
    }

    #[test]
    fn syscall_convention() {
        let frame = syscall_frame();
        assert_eq!(frame.syscall_number(), 56);
        assert_eq!(frame.syscall_args(), [1, 2, 3, 4, 5, 6]);
        let clone = frame.clone_args();
        assert_eq!(
            (
                clone.flags,
                clone.stack,
                clone.parent_tid,
                clone.child_tid,
                clone.tls
            ),
            (1, 2, 3, 4, 5)
        );
    }

    #[test]
    fn restart_rewinds_to_the_syscall_instruction() {
        let mut frame = syscall_frame();
        let restart = frame.syscall_restart();
        frame.set_return_val(-4);
        restart.restore(&mut frame);
        assert_eq!((frame.rax, frame.rip), (56, 0x40_1000));
    }

    #[test]
    fn exec_frame_is_a_clean_user_frame() {
        let mut frame = syscall_frame();
        frame.reset_for_exec(0x1000, 0x2000, true);
        assert_eq!((frame.cs, frame.ss), (USER_CS, USER_SS));
        assert_eq!(
            (frame.rip, frame.rsp, frame.eflags),
            (0x1000, 0x2000, 0x202)
        );
        assert_eq!((frame.rax, frame.rdx), (0, 0));
        assert_eq!((frame.fx.word(0), frame.fx.word(24)), (0x37f, 0x1f80));
        frame.mask_return_irq();
        assert_eq!(frame.eflags, 2);
    }

    #[test]
    fn signal_stack_alignment_and_red_zone() {
        for rsp in 0x7fff_0000u64..0x7fff_0040 {
            for (red_zone, skip) in [(true, 128), (false, 0)] {
                let (frame, fpstate) = signal_stack(rsp, red_zone, 440).unwrap();
                assert_eq!(frame % 16, 8);
                assert_eq!(fpstate % 64, 0);
                assert!(frame + 440 <= fpstate);
                // The highest aligned slot below the skipped bytes.
                assert_eq!(fpstate, (rsp - skip - 512) & !63);
            }
        }
        for red_zone in [true, false] {
            assert_eq!(signal_stack(0, red_zone, 440), None);
            assert_eq!(signal_stack(700, red_zone, 440), None);
        }
    }

    #[test]
    fn handler_entry_registers() {
        let mut frame = syscall_frame();
        frame.eflags |= EFLAGS_DF | EFLAGS_TF;
        frame.fx.0[160] = 0xaa;
        frame.enter_signal_handler(0x5000, 0x6008, [11, 0x7000, 0x8000]);
        assert_eq!((frame.rdi, frame.rsi, frame.rdx), (11, 0x7000, 0x8000));
        assert_eq!((frame.rip, frame.rsp, frame.rax), (0x5000, 0x6008, 0));
        assert_eq!(frame.eflags & (EFLAGS_DF | EFLAGS_TF), 0);
        assert_eq!(frame.fx, FxState::new());
    }

    #[test]
    fn sigcontext_roundtrip() {
        let mut saved = syscall_frame();
        [saved.rbx, saved.r15, saved.rcx] = [7, 8, 9];
        saved.fx.0[160] = 0x5a;
        let sc = saved.sigcontext(0x42, 0x9000);
        assert_eq!(
            (sc.oldmask, sc.fpstate, sc.cs, sc.ss),
            (0x42, 0x9000, 0x23, 0x1b)
        );

        let mut current = TrapFrame::empty_user();
        current.eflags = 0x202;
        assert!(current.restore_sigcontext(&sc, Some(&saved.user_fpstate())));
        assert_eq!(current.syscall_args(), saved.syscall_args());
        assert_eq!(current.sigcontext(0x42, 0x9000), sc);
        assert_eq!(current.fx.0[160], 0x5a);
        assert_eq!(current.orig_rax, NO_SYSCALL);
    }

    #[test]
    fn sigreturn_cannot_gain_privilege_or_fault_the_kernel() {
        let mut frame = syscall_frame();
        frame.eflags = 0x202;
        let mut sc = frame.sigcontext(0, 0);
        sc.cs = 0x08;
        sc.ss = 0x10;
        sc.eflags = !EFLAGS_IF;
        let mut fx = FxState::new();
        fx.set_word(24, u32::MAX);
        fx.set_word(28, u32::MAX);
        fx.0[FX_RESERVED..].fill(0xff);
        assert!(frame.restore_sigcontext(&sc, Some(&fx)));
        assert_eq!((frame.cs, frame.ss), (USER_CS, USER_SS));
        assert_eq!(frame.eflags, 0x202 | EFLAGS_USER);
        assert_eq!(frame.fx.word(24), MXCSR_DEFAULT_MASK);
        assert_eq!(frame.fx.0[FX_RESERVED..], [0; 96]);

        let limit = crate::mmu::USER_VA_LIMIT as u64;
        for (rip, rsp) in [(limit, 0), (0, limit), (0xffff_8000_0000_0000, 0)] {
            let before = frame.rip;
            sc.rip = rip;
            sc.rsp = rsp;
            assert!(!frame.restore_sigcontext(&sc, None));
            assert_eq!(frame.rip, before);
        }
    }

    #[test]
    fn fault_info_is_not_leaked_to_syscall_signals() {
        let mut frame = syscall_frame();
        frame.trap_nr = TRAP_PF;
        frame.cr2 = 0xdead_0000;
        assert_eq!(frame.signal_fault_info(SIGSEGV), (SI_USER, 0));
        assert_eq!(frame.sigcontext(0, 0).cr2, 0);
        assert_eq!(frame.signal_fault_info(SIGSYS), (SYS_SECCOMP, frame.rip));

        frame.orig_rax = NO_SYSCALL;
        assert_eq!(frame.signal_fault_info(SIGSEGV), (SEGV_MAPERR, 0xdead_0000));
        frame.error_code = 5;
        assert_eq!(frame.signal_fault_info(SIGSEGV), (SEGV_ACCERR, 0xdead_0000));
        assert_eq!(frame.sigcontext(0, 0).cr2, 0xdead_0000);
    }
}
