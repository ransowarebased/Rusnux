//! `seccomp(2)`, the classic BPF validator, interpreter and filter stack.
//!
//! All structures and constants match the AArch64 Linux `seccomp_data` /
//! `sock_filter` binary ABI using a clean-room, zero-`unsafe`, `#![no_std]`
//! implementation. No `unsafe` code.

#![forbid(unsafe_code)]

use super::{
    uaccess, KernelSyscallRuntime, MAX_SECCOMP_FILTERS, MAX_SECCOMP_INSNS, SECCOMP_FILTER_FLAG_LOG,
    SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC, SECCOMP_GET_ACTION_AVAIL,
    SECCOMP_MODE_FILTER, SECCOMP_MODE_STRICT, SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT,
};
use alloc::boxed::Box;
use core::mem::{offset_of, size_of};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::syscall_nr::{
    SYS_EXIT, SYS_EXIT_GROUP, SYS_READ, SYS_RT_SIGRETURN, SYS_WRITE,
};

const SECCOMP_KNOWN_FILTER_FLAGS: u32 =
    SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_LOG | SECCOMP_FILTER_FLAG_SPEC_ALLOW;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SockFprog {
    pub(super) len: u16,
    pub(super) _pad: [u8; 6],
    pub(super) filter: u64,
}

const _: () = assert!(size_of::<SockFprog>() == 16);

pub(super) fn sys_seccomp(
    rt: &mut KernelSyscallRuntime,
    op: u32,
    flags: u32,
    args: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    match op {
        SECCOMP_SET_MODE_STRICT => {
            if flags != 0 || args != 0 || rt.seccomp_mode == SECCOMP_MODE_FILTER {
                return Err(Errno::EINVAL);
            }
            rt.seccomp_mode = SECCOMP_MODE_STRICT;
            Ok(0)
        }
        SECCOMP_SET_MODE_FILTER => rt.install_seccomp_filter(flags, args),
        SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 {
                return Err(Errno::EINVAL);
            }
            if args == 0 {
                return Err(Errno::EFAULT);
            }
            let action: u32 = uaccess::read_user_val(args)?;
            match action {
                SECCOMP_RET_KILL_PROCESS
                | SECCOMP_RET_KILL_THREAD
                | SECCOMP_RET_TRAP
                | SECCOMP_RET_ERRNO
                | SECCOMP_RET_USER_NOTIF
                | SECCOMP_RET_TRACE
                | SECCOMP_RET_LOG
                | SECCOMP_RET_ALLOW => Ok(0),
                _ => Err(Errno::EOPNOTSUPP),
            }
        }
        _ => Err(Errno::EINVAL),
    }
}

fn seccomp_to_errno(err: SeccompError) -> Errno {
    match err {
        SeccompError::StackFull => Errno::ENOMEM,
        _ => Errno::EINVAL,
    }
}

impl KernelSyscallRuntime {
    /// Returns the active `seccomp` mode (`0` disabled, `1` strict, `2` filter).
    pub const fn seccomp_mode(&self) -> u32 {
        self.seccomp_mode
    }

    /// Evaluates active `seccomp` policy against `(nr, args)` without mutating state.
    pub fn evaluate_seccomp(&self, nr: usize, args: [usize; 6]) -> u32 {
        match self.seccomp_mode {
            SECCOMP_MODE_STRICT => match nr {
                SYS_READ | SYS_WRITE | SYS_EXIT | SYS_EXIT_GROUP | SYS_RT_SIGRETURN => {
                    SECCOMP_RET_ALLOW
                }
                _ => SECCOMP_RET_KILL_THREAD,
            },
            SECCOMP_MODE_FILTER => {
                let Some(ref stack) = self.seccomp_stack else {
                    return SECCOMP_RET_ALLOW;
                };
                let data = SeccompData {
                    nr: nr as i32,
                    arch: AUDIT_ARCH_AARCH64,
                    instruction_pointer: 0,
                    args: [
                        args[0] as u64,
                        args[1] as u64,
                        args[2] as u64,
                        args[3] as u64,
                        args[4] as u64,
                        args[5] as u64,
                    ],
                };
                stack.evaluate(&data)
            }
            _ => SECCOMP_RET_ALLOW,
        }
    }

    pub(super) fn seccomp_guard(&self) -> Result<(), Errno> {
        if let Some(err) = self.seccomp_blocked {
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn install_seccomp_filter(
        &mut self,
        flags: u32,
        fprog_ptr: usize,
    ) -> Result<usize, Errno> {
        if self.seccomp_mode == SECCOMP_MODE_STRICT {
            return Err(Errno::EINVAL);
        }
        if (flags & !SECCOMP_KNOWN_FILTER_FLAGS) != 0 {
            return Err(Errno::EINVAL);
        }
        if !self.no_new_privs && self.euid != 0 {
            return Err(Errno::EACCES);
        }
        if fprog_ptr == 0 {
            return Err(Errno::EFAULT);
        }
        let fprog: SockFprog = uaccess::read_user_val(fprog_ptr)?;
        let count = fprog.len as usize;
        if count == 0 || count > MAX_SECCOMP_INSNS || fprog.filter == 0 {
            return Err(Errno::EINVAL);
        }
        let mut insns = alloc::vec![SockFilter::default(); count];
        let byte_len = count
            .checked_mul(size_of::<SockFilter>())
            .ok_or(Errno::EINVAL)?;
        uaccess::validate_user_range(fprog.filter as usize, byte_len, false)?;
        for (i, slot) in insns.iter_mut().enumerate() {
            let addr = (fprog.filter as usize)
                .checked_add(i * size_of::<SockFilter>())
                .ok_or(Errno::EFAULT)?;
            *slot = uaccess::read_user_val(addr)?;
        }
        let stack = self.seccomp_stack.get_or_insert_with(|| {
            Box::new(SeccompFilterStack::<MAX_SECCOMP_FILTERS, MAX_SECCOMP_INSNS>::new())
        });
        stack.push_filter(&insns).map_err(seccomp_to_errno)?;
        self.seccomp_mode = SECCOMP_MODE_FILTER;
        Ok(0)
    }
}

// Classic BPF machine.

/// AArch64 ELF machine architecture id (`EM_AARCH64`).
pub const EM_AARCH64: u32 = 183;
/// Audit architecture flag for 64-bit targets.
pub const AUDIT_ARCH_64BIT: u32 = 0x8000_0000;
/// Audit architecture flag for little-endian targets.
pub const AUDIT_ARCH_LE: u32 = 0x4000_0000;
/// Audit architecture identifier for little-endian AArch64 (`0xC000_00B7`).
pub const AUDIT_ARCH_AARCH64: u32 = EM_AARCH64 | AUDIT_ARCH_64BIT | AUDIT_ARCH_LE;

/// Exact byte length of [`SeccompData`].
pub const SECCOMP_DATA_LEN: usize = 64;
/// Maximum number of instructions permitted in a classic BPF seccomp program.
pub const BPF_MAXINSNS: usize = 4096;
/// Number of 32-bit scratch memory words (`M[0..16]`).
pub const BPF_MEMWORDS: usize = 16;

// --- Classic BPF instruction classes (`code & 0x07`) ---
/// Bitmask extracting the instruction class field (`code & 0x07`).
pub const BPF_CLASS_MASK: u16 = 0x07;
/// Load into accumulator `A`.
pub const BPF_LD: u16 = 0x00;
/// Load into index register `X`.
pub const BPF_LDX: u16 = 0x01;
/// Store accumulator `A` into scratch memory `M[k]`.
pub const BPF_ST: u16 = 0x02;
/// Store index register `X` into scratch memory `M[k]`.
pub const BPF_STX: u16 = 0x03;
/// Arithmetic or bitwise operation on accumulator `A`.
pub const BPF_ALU: u16 = 0x04;
/// Unconditional or conditional jump instruction.
pub const BPF_JMP: u16 = 0x05;
/// Return verdict from the filter program.
pub const BPF_RET: u16 = 0x06;
/// Miscellaneous register-transfer instruction.
pub const BPF_MISC: u16 = 0x07;

// --- Classic BPF operand sizes (`code & 0x18`) ---
/// Bitmask extracting the operand width field (`code & 0x18`).
pub const BPF_SIZE_MASK: u16 = 0x18;
/// 32-bit word operand (`W`).
pub const BPF_W: u16 = 0x00;
/// 16-bit halfword operand (`H`).
pub const BPF_H: u16 = 0x08;
/// 8-bit byte operand (`B`).
pub const BPF_B: u16 = 0x10;

// --- Classic BPF load addressing modes (`code & 0xE0`) ---
/// Bitmask extracting the load addressing mode field (`code & 0xE0`).
pub const BPF_MODE_MASK: u16 = 0xE0;
/// Immediate constant operand `k`.
pub const BPF_IMM: u16 = 0x00;
/// Absolute byte offset load from `seccomp_data`.
pub const BPF_ABS: u16 = 0x20;
/// Scratch memory slot load `M[k]`.
pub const BPF_MEM: u16 = 0x60;
/// Load total byte length of `seccomp_data` ([`SECCOMP_DATA_LEN`]).
pub const BPF_LEN: u16 = 0x80;

// --- Classic BPF ALU operations (`code & 0xF0`) ---
/// Bitmask extracting the ALU or jump operation field (`code & 0xF0`).
pub const BPF_OP_MASK: u16 = 0xF0;
/// Wrapping addition (`A += rhs`).
pub const BPF_ADD: u16 = 0x00;
/// Wrapping subtraction (`A -= rhs`).
pub const BPF_SUB: u16 = 0x10;
/// Wrapping multiplication (`A *= rhs`).
pub const BPF_MUL: u16 = 0x20;
/// Unsigned division (`A /= rhs`).
pub const BPF_DIV: u16 = 0x30;
/// Bitwise OR (`A |= rhs`).
pub const BPF_OR: u16 = 0x40;
/// Bitwise AND (`A &= rhs`).
pub const BPF_AND: u16 = 0x50;
/// Logical shift left (`A <<= rhs`, yielding 0 if `rhs >= 32`).
pub const BPF_LSH: u16 = 0x60;
/// Logical shift right (`A >>= rhs`, yielding 0 if `rhs >= 32`).
pub const BPF_RSH: u16 = 0x70;
/// Unary two's-complement negation (`A = -A`).
pub const BPF_NEG: u16 = 0x80;
/// Unsigned modulo (`A %= rhs`).
pub const BPF_MOD: u16 = 0x90;
/// Bitwise XOR (`A ^= rhs`).
pub const BPF_XOR: u16 = 0xA0;

// --- Classic BPF jump operations (`code & 0xF0`) ---
/// Unconditional relative forward jump by `k`.
pub const BPF_JA: u16 = 0x00;
/// Jump if equal (`A == rhs`).
pub const BPF_JEQ: u16 = 0x10;
/// Jump if strictly greater than (`A > rhs`, unsigned).
pub const BPF_JGT: u16 = 0x20;
/// Jump if greater than or equal (`A >= rhs`, unsigned).
pub const BPF_JGE: u16 = 0x30;
/// Jump if bitwise intersection is non-zero (`(A & rhs) != 0`).
pub const BPF_JSET: u16 = 0x40;

// --- Classic BPF source operand (`code & 0x08`) ---
/// Bitmask extracting the ALU/jump source operand flag (`code & 0x08`).
pub const BPF_SRC_MASK: u16 = 0x08;
/// Use immediate constant `k` as the right-hand operand.
pub const BPF_K: u16 = 0x00;
/// Use index register `X` as the right-hand operand.
pub const BPF_X: u16 = 0x08;

// --- Classic BPF return value source (`code & 0x18`) ---
/// Bitmask extracting the return-value source field (`code & 0x18`).
pub const BPF_RVAL_MASK: u16 = 0x18;
/// Return the value in accumulator `A`.
pub const BPF_A: u16 = 0x10;

// --- Classic BPF misc operations (`code & 0xF8`) ---
/// Bitmask extracting the miscellaneous operation code (`code & 0xF8`).
pub const BPF_MISCOP_MASK: u16 = 0xF8;
/// Transfer accumulator `A` to index register `X` (`X = A`).
pub const BPF_TAX: u16 = 0x00;
/// Transfer index register `X` to accumulator `A` (`A = X`).
pub const BPF_TXA: u16 = 0x80;

// --- Seccomp return value masks & actions ---
/// Full mask covering the action field including `KILL_PROCESS`'s sign bit.
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xFFFF_0000;
/// Action mask excluding bit 31.
pub const SECCOMP_RET_ACTION: u32 = 0x7FFF_0000;
/// Lower 16-bit data mask (e.g., errno code or trace message).
pub const SECCOMP_RET_DATA: u32 = 0x0000_FFFF;

/// Kill the entire process (thread group). Strictest verdict.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
/// Kill the calling thread only.
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
/// Compatibility alias for [`SECCOMP_RET_KILL_THREAD`].
pub const SECCOMP_RET_KILL: u32 = SECCOMP_RET_KILL_THREAD;
/// Deliver `SIGSYS` to the calling thread.
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
/// Return `-errno` (errno in lower 16 bits) without executing the syscall.
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// Forward the syscall decision to a userspace notifier listener.
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7FC0_0000;
/// Notify a ptrace tracer before executing the syscall.
pub const SECCOMP_RET_TRACE: u32 = 0x7FF0_0000;
/// Allow the syscall while logging the event.
pub const SECCOMP_RET_LOG: u32 = 0x7FFC_0000;
/// Allow the syscall unconditionally.
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

/// Extract the action portion of a seccomp verdict.
#[inline]
pub const fn seccomp_ret_action(ret: u32) -> u32 {
    ret & SECCOMP_RET_ACTION_FULL
}

/// Extract the lower 16-bit data field (e.g. errno value) of a seccomp verdict.
#[inline]
pub const fn seccomp_ret_data(ret: u32) -> u32 {
    ret & SECCOMP_RET_DATA
}

/// Construct a `SECCOMP_RET_ERRNO | errno` verdict.
#[inline]
pub const fn seccomp_ret_errno(errno: u16) -> u32 {
    SECCOMP_RET_ERRNO | (errno as u32)
}

/// Signed priority rank of a seccomp verdict (lower value = stricter action).
///
/// Treating `ret & SECCOMP_RET_ACTION_FULL` as signed `i32` orders all actions
/// identically to Linux:
/// `KILL_PROCESS < KILL_THREAD < TRAP < ERRNO < USER_NOTIF < TRACE < LOG < ALLOW`.
#[inline]
pub const fn seccomp_action_rank(ret: u32) -> i32 {
    (ret & SECCOMP_RET_ACTION_FULL) as i32
}

/// ABI-exact `struct seccomp_data` passed to classic BPF seccomp filters.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeccompData {
    /// System call number (offset 0).
    pub nr: i32,
    /// Audit architecture identifier (offset 4; [`AUDIT_ARCH_AARCH64`] on ARM64).
    pub arch: u32,
    /// CPU instruction pointer at syscall entry (offset 8).
    pub instruction_pointer: u64,
    /// Raw syscall arguments `x0..x5` (offsets 16..64).
    pub args: [u64; 6],
}

const _: () = assert!(size_of::<SeccompData>() == SECCOMP_DATA_LEN);
const _: () = assert!(offset_of!(SeccompData, nr) == 0);
const _: () = assert!(offset_of!(SeccompData, arch) == 4);
const _: () = assert!(offset_of!(SeccompData, instruction_pointer) == 8);
const _: () = assert!(offset_of!(SeccompData, args) == 16);

impl SeccompData {
    /// Serialize this structure into its exact 64-byte little-endian layout.
    pub const fn to_le_bytes(&self) -> [u8; SECCOMP_DATA_LEN] {
        let mut out = [0u8; SECCOMP_DATA_LEN];
        let nr = self.nr.to_le_bytes();
        out[0] = nr[0];
        out[1] = nr[1];
        out[2] = nr[2];
        out[3] = nr[3];

        let arch = self.arch.to_le_bytes();
        out[4] = arch[0];
        out[5] = arch[1];
        out[6] = arch[2];
        out[7] = arch[3];

        let ip = self.instruction_pointer.to_le_bytes();
        let mut i = 0;
        while i < 8 {
            out[8 + i] = ip[i];
            i += 1;
        }

        let mut arg_idx = 0;
        while arg_idx < 6 {
            let bytes = self.args[arg_idx].to_le_bytes();
            let base = 16 + arg_idx * 8;
            let mut j = 0;
            while j < 8 {
                out[base + j] = bytes[j];
                j += 1;
            }
            arg_idx += 1;
        }
        out
    }

    /// Helper to read a `u32` at a validated offset/size from the LE image.
    #[inline]
    fn load_le(bytes: &[u8; SECCOMP_DATA_LEN], offset: usize, size: usize) -> Result<u32, SeccompError> {
        if offset % size != 0 {
            return Err(SeccompError::UnalignedDataAccess);
        }
        let end = offset.checked_add(size).ok_or(SeccompError::InvalidDataOffset)?;
        if end > SECCOMP_DATA_LEN {
            return Err(SeccompError::InvalidDataOffset);
        }
        match size {
            1 => Ok(u32::from(bytes[offset])),
            2 => Ok(u32::from(u16::from_le_bytes([bytes[offset], bytes[offset + 1]]))),
            4 => Ok(u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ])),
            _ => Err(SeccompError::InvalidOpcode),
        }
    }
}

/// ABI-exact `struct sock_filter` representing one classic BPF instruction.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockFilter {
    /// Opcode bitfield (`BPF_*`).
    pub code: u16,
    /// Relative jump offset when condition is true.
    pub jt: u8,
    /// Relative jump offset when condition is false.
    pub jf: u8,
    /// Generic multiuse constant field.
    pub k: u32,
}

const _: () = assert!(size_of::<SockFilter>() == 8);
const _: () = assert!(offset_of!(SockFilter, code) == 0);
const _: () = assert!(offset_of!(SockFilter, jt) == 2);
const _: () = assert!(offset_of!(SockFilter, jf) == 3);
const _: () = assert!(offset_of!(SockFilter, k) == 4);

impl SockFilter {
    /// Construct a non-jump instruction (`BPF_STMT`).
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self { code, jt: 0, jf: 0, k }
    }

    /// Construct a conditional jump instruction (`BPF_JUMP`).
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

/// Errors produced by seccomp filter validation, loading, or evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompError {
    /// Filter program contains zero instructions.
    EmptyProgram,
    /// Filter exceeds `BPF_MAXINSNS` or the stack's `MAX_INSNS` capacity.
    ProgramTooLong,
    /// Final instruction is not a `BPF_RET` opcode.
    MissingReturn,
    /// Instruction opcode or addressing mode is unsupported or malformed.
    InvalidOpcode,
    /// `BPF_ABS` offset is outside `0..64` for the requested load size.
    InvalidDataOffset,
    /// `BPF_ABS` offset is not naturally aligned for the requested load size.
    UnalignedDataAccess,
    /// Scratch memory index is outside `0..16`.
    InvalidMemIndex,
    /// Jump attempts to move backward or wraps past the end of address space.
    BackwardJump,
    /// Jump target falls outside the program bounds.
    JumpOutOfBounds,
    /// Division or modulo by zero (immediate at validation or `X == 0` at runtime).
    DivByZero,
    /// Shift amount `>= 32` for immediate `BPF_LSH` / `BPF_RSH`.
    InvalidShift,
    /// `SeccompFilterStack` has reached `MAX_FILTERS`.
    StackFull,
    /// Interpreter loop exceeded its bounded instruction budget.
    ExecutionLimitExceeded,
}

#[inline]
const fn bpf_size_bytes(code: u16) -> Option<usize> {
    match code & BPF_SIZE_MASK {
        BPF_W => Some(4),
        BPF_H => Some(2),
        BPF_B => Some(1),
        _ => None,
    }
}

#[inline]
fn check_forward_jump(idx: usize, offset: usize, len: usize) -> Result<(), SeccompError> {
    let next = idx.checked_add(1).ok_or(SeccompError::BackwardJump)?;
    let target = next.checked_add(offset).ok_or(SeccompError::BackwardJump)?;
    if target <= idx {
        return Err(SeccompError::BackwardJump);
    }
    if target >= len {
        return Err(SeccompError::JumpOutOfBounds);
    }
    Ok(())
}

/// Validate a classic BPF seccomp filter program before installation/execution.
///
/// Enforces:
/// - non-empty, length `<= BPF_MAXINSNS`,
/// - ends with a `BPF_RET` instruction,
/// - only supported classic BPF opcodes and modes,
/// - `BPF_ABS` loads stay within `0..64` and are naturally aligned,
/// - `BPF_MEM` / `BPF_ST` / `BPF_STX` scratch indices stay within `0..16`,
/// - forward-only jumps landing strictly inside `insns`,
/// - no immediate division/modulo by zero,
/// - no immediate shift count `>= 32`.
pub fn validate_program(insns: &[SockFilter]) -> Result<(), SeccompError> {
    let len = insns.len();
    if len == 0 {
        return Err(SeccompError::EmptyProgram);
    }
    if len > BPF_MAXINSNS {
        return Err(SeccompError::ProgramTooLong);
    }

    let last = &insns[len - 1];
    if (last.code & BPF_CLASS_MASK) != BPF_RET {
        return Err(SeccompError::MissingReturn);
    }

    for (idx, insn) in insns.iter().enumerate() {
        let code = insn.code;
        match code & BPF_CLASS_MASK {
            BPF_LD => match code & BPF_MODE_MASK {
                BPF_ABS => {
                    let size = bpf_size_bytes(code).ok_or(SeccompError::InvalidOpcode)?;
                    if code != (BPF_LD | (code & BPF_SIZE_MASK) | BPF_ABS) {
                        return Err(SeccompError::InvalidOpcode);
                    }
                    let off = insn.k as usize;
                    if u64::from(insn.k)
                        .checked_add(size as u64)
                        .is_none_or(|end| end > SECCOMP_DATA_LEN as u64)
                    {
                        return Err(SeccompError::InvalidDataOffset);
                    }
                    if off % size != 0 {
                        return Err(SeccompError::UnalignedDataAccess);
                    }
                }
                BPF_IMM | BPF_LEN => {
                    if code != (BPF_LD | BPF_W | (code & BPF_MODE_MASK)) {
                        return Err(SeccompError::InvalidOpcode);
                    }
                }
                BPF_MEM => {
                    if code != (BPF_LD | BPF_W | BPF_MEM) {
                        return Err(SeccompError::InvalidOpcode);
                    }
                    if (insn.k as usize) >= BPF_MEMWORDS {
                        return Err(SeccompError::InvalidMemIndex);
                    }
                }
                _ => return Err(SeccompError::InvalidOpcode),
            },

            BPF_LDX => match code & BPF_MODE_MASK {
                BPF_IMM | BPF_LEN => {
                    if code != (BPF_LDX | BPF_W | (code & BPF_MODE_MASK)) {
                        return Err(SeccompError::InvalidOpcode);
                    }
                }
                BPF_MEM => {
                    if code != (BPF_LDX | BPF_W | BPF_MEM) {
                        return Err(SeccompError::InvalidOpcode);
                    }
                    if (insn.k as usize) >= BPF_MEMWORDS {
                        return Err(SeccompError::InvalidMemIndex);
                    }
                }
                _ => return Err(SeccompError::InvalidOpcode),
            },

            BPF_ST => {
                if code != BPF_ST {
                    return Err(SeccompError::InvalidOpcode);
                }
                if (insn.k as usize) >= BPF_MEMWORDS {
                    return Err(SeccompError::InvalidMemIndex);
                }
            }

            BPF_STX => {
                if code != BPF_STX {
                    return Err(SeccompError::InvalidOpcode);
                }
                if (insn.k as usize) >= BPF_MEMWORDS {
                    return Err(SeccompError::InvalidMemIndex);
                }
            }

            BPF_ALU => {
                let op = code & BPF_OP_MASK;
                let src = code & BPF_SRC_MASK;
                match op {
                    BPF_NEG => {
                        if code != (BPF_ALU | BPF_NEG) {
                            return Err(SeccompError::InvalidOpcode);
                        }
                    }
                    BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_XOR => {
                        if src != BPF_K && src != BPF_X {
                            return Err(SeccompError::InvalidOpcode);
                        }
                    }
                    BPF_DIV | BPF_MOD => {
                        if src != BPF_K && src != BPF_X {
                            return Err(SeccompError::InvalidOpcode);
                        }
                        if src == BPF_K && insn.k == 0 {
                            return Err(SeccompError::DivByZero);
                        }
                    }
                    BPF_LSH | BPF_RSH => {
                        if src != BPF_K && src != BPF_X {
                            return Err(SeccompError::InvalidOpcode);
                        }
                        if src == BPF_K && insn.k >= 32 {
                            return Err(SeccompError::InvalidShift);
                        }
                    }
                    _ => return Err(SeccompError::InvalidOpcode),
                }
            }

            BPF_JMP => match code & BPF_OP_MASK {
                BPF_JA => {
                    if code != (BPF_JMP | BPF_JA) {
                        return Err(SeccompError::InvalidOpcode);
                    }
                    // Treat negative signed 32-bit offsets explicitly as backward jumps.
                    if (insn.k as i32) < 0 {
                        return Err(SeccompError::BackwardJump);
                    }
                    check_forward_jump(idx, insn.k as usize, len)?;
                }
                BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => {
                    let src = code & BPF_SRC_MASK;
                    if src != BPF_K && src != BPF_X {
                        return Err(SeccompError::InvalidOpcode);
                    }
                    check_forward_jump(idx, insn.jt as usize, len)?;
                    check_forward_jump(idx, insn.jf as usize, len)?;
                }
                _ => return Err(SeccompError::InvalidOpcode),
            },

            BPF_RET => match code & BPF_RVAL_MASK {
                BPF_K | BPF_A | BPF_X => {
                    if (code & !(BPF_CLASS_MASK | BPF_RVAL_MASK)) != 0 {
                        return Err(SeccompError::InvalidOpcode);
                    }
                }
                _ => return Err(SeccompError::InvalidOpcode),
            },

            BPF_MISC => match code & BPF_MISCOP_MASK {
                BPF_TAX | BPF_TXA => {}
                _ => return Err(SeccompError::InvalidOpcode),
            },

            _ => return Err(SeccompError::InvalidOpcode),
        }
    }

    Ok(())
}

/// Evaluate a pre-validated classic BPF seccomp program against `data`.
fn eval_validated(insns: &[SockFilter], data: &SeccompData) -> Result<u32, SeccompError> {
    let bytes = data.to_le_bytes();
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; BPF_MEMWORDS];
    let mut pc: usize = 0;
    let len = insns.len();
    let mut steps: usize = 0;

    while pc < len {
        if steps >= len {
            return Err(SeccompError::ExecutionLimitExceeded);
        }
        steps += 1;

        let insn = &insns[pc];
        let code = insn.code;
        match code & BPF_CLASS_MASK {
            BPF_LD => match code & BPF_MODE_MASK {
                BPF_ABS => {
                    let size = bpf_size_bytes(code).ok_or(SeccompError::InvalidOpcode)?;
                    a = SeccompData::load_le(&bytes, insn.k as usize, size)?;
                }
                BPF_IMM => a = insn.k,
                BPF_LEN => a = SECCOMP_DATA_LEN as u32,
                BPF_MEM => {
                    let slot = insn.k as usize;
                    if slot >= BPF_MEMWORDS {
                        return Err(SeccompError::InvalidMemIndex);
                    }
                    a = mem[slot];
                }
                _ => return Err(SeccompError::InvalidOpcode),
            },

            BPF_LDX => match code & BPF_MODE_MASK {
                BPF_IMM => x = insn.k,
                BPF_LEN => x = SECCOMP_DATA_LEN as u32,
                BPF_MEM => {
                    let slot = insn.k as usize;
                    if slot >= BPF_MEMWORDS {
                        return Err(SeccompError::InvalidMemIndex);
                    }
                    x = mem[slot];
                }
                _ => return Err(SeccompError::InvalidOpcode),
            },

            BPF_ST => {
                let slot = insn.k as usize;
                if slot >= BPF_MEMWORDS {
                    return Err(SeccompError::InvalidMemIndex);
                }
                mem[slot] = a;
            }

            BPF_STX => {
                let slot = insn.k as usize;
                if slot >= BPF_MEMWORDS {
                    return Err(SeccompError::InvalidMemIndex);
                }
                mem[slot] = x;
            }

            BPF_ALU => {
                let op = code & BPF_OP_MASK;
                let rhs = if (code & BPF_SRC_MASK) == BPF_X { x } else { insn.k };
                match op {
                    BPF_ADD => a = a.wrapping_add(rhs),
                    BPF_SUB => a = a.wrapping_sub(rhs),
                    BPF_MUL => a = a.wrapping_mul(rhs),
                    BPF_DIV => {
                        if rhs == 0 {
                            return Err(SeccompError::DivByZero);
                        }
                        a /= rhs;
                    }
                    BPF_MOD => {
                        if rhs == 0 {
                            return Err(SeccompError::DivByZero);
                        }
                        a %= rhs;
                    }
                    BPF_OR => a |= rhs,
                    BPF_AND => a &= rhs,
                    BPF_XOR => a ^= rhs,
                    BPF_LSH => a = if rhs >= 32 { 0 } else { a << rhs },
                    BPF_RSH => a = if rhs >= 32 { 0 } else { a >> rhs },
                    BPF_NEG => a = a.wrapping_neg(),
                    _ => return Err(SeccompError::InvalidOpcode),
                }
            }

            BPF_JMP => match code & BPF_OP_MASK {
                BPF_JA => {
                    if (insn.k as i32) < 0 {
                        return Err(SeccompError::BackwardJump);
                    }
                    let next = pc
                        .checked_add(1)
                        .and_then(|n| n.checked_add(insn.k as usize))
                        .ok_or(SeccompError::BackwardJump)?;
                    if next >= len {
                        return Err(SeccompError::JumpOutOfBounds);
                    }
                    pc = next;
                    continue;
                }
                BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => {
                    let rhs = if (code & BPF_SRC_MASK) == BPF_X { x } else { insn.k };
                    let cond = match code & BPF_OP_MASK {
                        BPF_JEQ => a == rhs,
                        BPF_JGT => a > rhs,
                        BPF_JGE => a >= rhs,
                        BPF_JSET => (a & rhs) != 0,
                        _ => return Err(SeccompError::InvalidOpcode),
                    };
                    let off = if cond { insn.jt } else { insn.jf } as usize;
                    let next = pc
                        .checked_add(1)
                        .and_then(|n| n.checked_add(off))
                        .ok_or(SeccompError::BackwardJump)?;
                    if next >= len {
                        return Err(SeccompError::JumpOutOfBounds);
                    }
                    pc = next;
                    continue;
                }
                _ => return Err(SeccompError::InvalidOpcode),
            },

            BPF_RET => {
                return match code & BPF_RVAL_MASK {
                    BPF_K => Ok(insn.k),
                    BPF_A => Ok(a),
                    BPF_X => Ok(x),
                    _ => Err(SeccompError::InvalidOpcode),
                };
            }

            BPF_MISC => match code & BPF_MISCOP_MASK {
                BPF_TAX => x = a,
                BPF_TXA => a = x,
                _ => return Err(SeccompError::InvalidOpcode),
            },

            _ => return Err(SeccompError::InvalidOpcode),
        }

        pc += 1;
    }

    Err(SeccompError::MissingReturn)
}

/// Validate and evaluate a classic BPF seccomp program against `data`.
///
/// Returns the raw 32-bit `SECCOMP_RET_*` verdict (including any lower 16-bit
/// data such as an errno value), or [`SeccompError::DivByZero`] if a runtime
/// `BPF_DIV | BPF_X` or `BPF_MOD | BPF_X` executes with `X == 0`.
pub fn eval_program(insns: &[SockFilter], data: &SeccompData) -> Result<u32, SeccompError> {
    validate_program(insns)?;
    eval_validated(insns, data)
}

/// Fixed-capacity stack of validated classic BPF seccomp filters.
///
/// Evaluation follows Linux semantics: filters run from newest to oldest, and
/// the strictest (lowest [`seccomp_action_rank`]) verdict wins while preserving
/// its lower 16-bit data field (e.g. errno). On equal action rank, the more
/// recently installed filter's verdict is kept.
pub struct SeccompFilterStack<const MAX_FILTERS: usize = 8, const MAX_INSNS: usize = 64> {
    filters: [[SockFilter; MAX_INSNS]; MAX_FILTERS],
    lens: [usize; MAX_FILTERS],
    count: usize,
}

impl<const MAX_FILTERS: usize, const MAX_INSNS: usize> Default
    for SeccompFilterStack<MAX_FILTERS, MAX_INSNS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_FILTERS: usize, const MAX_INSNS: usize> SeccompFilterStack<MAX_FILTERS, MAX_INSNS> {
    /// Create an empty filter stack.
    pub const fn new() -> Self {
        Self {
            filters: [[SockFilter {
                code: 0,
                jt: 0,
                jf: 0,
                k: 0,
            }; MAX_INSNS]; MAX_FILTERS],
            lens: [0; MAX_FILTERS],
            count: 0,
        }
    }

    /// Number of installed filters.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no filters have been installed.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Maximum number of filters this stack can hold.
    #[inline]
    pub const fn capacity(&self) -> usize {
        MAX_FILTERS
    }

    /// Maximum number of instructions per filter slot.
    #[inline]
    pub const fn max_insns(&self) -> usize {
        MAX_INSNS
    }

    /// Remove all installed filters from the stack.
    pub fn clear(&mut self) {
        self.lens = [0; MAX_FILTERS];
        self.count = 0;
    }

    /// Validate and push a filter onto the stack.
    pub fn push_filter(&mut self, insns: &[SockFilter]) -> Result<(), SeccompError> {
        if self.count >= MAX_FILTERS {
            return Err(SeccompError::StackFull);
        }
        if insns.len() > MAX_INSNS {
            return Err(SeccompError::ProgramTooLong);
        }
        validate_program(insns)?;

        let slot = &mut self.filters[self.count];
        slot[..insns.len()].copy_from_slice(insns);
        self.lens[self.count] = insns.len();
        self.count += 1;
        Ok(())
    }

    /// Evaluate all stacked filters, propagating any runtime error.
    pub fn evaluate_checked(&self, data: &SeccompData) -> Result<u32, SeccompError> {
        let mut verdict = SECCOMP_RET_ALLOW;
        let mut i = self.count;
        while i > 0 {
            i -= 1;
            let prog = &self.filters[i][..self.lens[i]];
            let cur = eval_validated(prog, data)?;
            if seccomp_action_rank(cur) < seccomp_action_rank(verdict) {
                verdict = cur;
            }
        }
        Ok(verdict)
    }

    /// Evaluate all stacked filters, failing closed to [`SECCOMP_RET_KILL_PROCESS`]
    /// on any runtime error (such as `X == 0` division).
    pub fn evaluate(&self, data: &SeccompData) -> u32 {
        match self.evaluate_checked(data) {
            Ok(v) => v,
            Err(_) => SECCOMP_RET_KILL_PROCESS,
        }
    }
}

/// Run an in-kernel self-test suite covering ABI layout, opcodes, validation,
/// and stacked filter precedence. Returns `true` iff every check passes.
pub fn selftest_seccomp() -> bool {
    const SYS_READ: u32 = 63;
    const SYS_WRITE: u32 = 64;
    const SYS_PTRACE: u32 = 117;
    const SYS_UNKNOWN: u32 = 999;
    const EPERM: u16 = 1;
    const EACCES: u16 = 13;

    // 1. Arch validation + syscall allow-list + ERRNO(EPERM) + KILL_THREAD.
    let policy = [
        // [0] A = data.arch
        SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, offset_of!(SeccompData, arch) as u32),
        // [1] if A == AUDIT_ARCH_AARCH64 goto +1 ([3]) else goto +0 ([2])
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        // [2] return KILL_PROCESS on wrong arch
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        // [3] A = data.nr
        SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, offset_of!(SeccompData, nr) as u32),
        // [4] if A == SYS_READ goto +3 ([8])
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_READ, 3, 0),
        // [5] if A == SYS_WRITE goto +2 ([8])
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_WRITE, 2, 0),
        // [6] if A == SYS_PTRACE goto +2 ([9])
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, SYS_PTRACE, 2, 0),
        // [7] unknown syscall -> KILL_THREAD
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_THREAD),
        // [8] ALLOW
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        // [9] ERRNO | EPERM
        SockFilter::stmt(BPF_RET | BPF_K, seccomp_ret_errno(EPERM)),
    ];

    let mk = |arch: u32, nr: i32, args: [u64; 6]| SeccompData {
        nr,
        arch,
        instruction_pointer: 0x0040_1000,
        args,
    };

    if eval_program(&policy, &mk(AUDIT_ARCH_AARCH64, SYS_READ as i32, [0; 6]))
        != Ok(SECCOMP_RET_ALLOW)
    {
        return false;
    }
    if eval_program(&policy, &mk(AUDIT_ARCH_AARCH64, SYS_WRITE as i32, [0; 6]))
        != Ok(SECCOMP_RET_ALLOW)
    {
        return false;
    }
    if eval_program(&policy, &mk(AUDIT_ARCH_AARCH64, SYS_PTRACE as i32, [0; 6]))
        != Ok(seccomp_ret_errno(EPERM))
    {
        return false;
    }
    if eval_program(&policy, &mk(AUDIT_ARCH_AARCH64, SYS_UNKNOWN as i32, [0; 6]))
        != Ok(SECCOMP_RET_KILL_THREAD)
    {
        return false;
    }
    // Non-AArch64 architecture (e.g. x86_64 = 0xC000_003E) must fail closed.
    if eval_program(&policy, &mk(0xC000_003E, SYS_READ as i32, [0; 6]))
        != Ok(SECCOMP_RET_KILL_PROCESS)
    {
        return false;
    }

    // 2. ALU (ADD/SUB/AND/OR/XOR/LSH/RSH/NEG), MEM (ST/LD/STX/LDX), TAX/TXA, LEN,
    //    and BPF_H / BPF_B loads.
    // Expected result:
    //   A = 10; A += 6 (=16); A -= 3 (=13); A |= 0x22 (=0x2F = 47);
    //   A &= 0x3F (=47); A ^= 0x0F (=0x20 = 32); A <<= 1 (=64); A >>= 2 (=16);
    //   ST M[0] = 16; TAX (X=16); STX M[1] = 16; LDX M[1] (X=16);
    //   A = NEG(A) (=-16 as u32); A = A + X (=0); LD M[0] (=16);
    //   TXA (=16); LD LEN (=64); RET A.
    let alu_prog = [
        SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 10),
        SockFilter::stmt(BPF_ALU | BPF_ADD | BPF_K, 6),
        SockFilter::stmt(BPF_ALU | BPF_SUB | BPF_K, 3),
        SockFilter::stmt(BPF_ALU | BPF_OR | BPF_K, 0x22),
        SockFilter::stmt(BPF_ALU | BPF_AND | BPF_K, 0x3F),
        SockFilter::stmt(BPF_ALU | BPF_XOR | BPF_K, 0x0F),
        SockFilter::stmt(BPF_ALU | BPF_LSH | BPF_K, 1),
        SockFilter::stmt(BPF_ALU | BPF_RSH | BPF_K, 2),
        SockFilter::stmt(BPF_ST, 0),
        SockFilter::stmt(BPF_MISC | BPF_TAX, 0),
        SockFilter::stmt(BPF_STX, 1),
        SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 0xDEAD_BEEF),
        SockFilter::stmt(BPF_LDX | BPF_W | BPF_MEM, 1),
        SockFilter::stmt(BPF_LD | BPF_W | BPF_MEM, 0),
        SockFilter::stmt(BPF_ALU | BPF_NEG, 0),
        SockFilter::stmt(BPF_ALU | BPF_ADD | BPF_X, 0), // -16 + 16 = 0
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 4),
        SockFilter::stmt(BPF_MISC | BPF_TXA, 0), // A = 16
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 16, 0, 2),
        SockFilter::stmt(BPF_LD | BPF_W | BPF_LEN, 0), // A = 64
        SockFilter::stmt(BPF_ALU | BPF_ADD | BPF_X, 0), // A = 80
        SockFilter::stmt(BPF_RET | BPF_A, 0),
    ];
    if eval_program(&alu_prog, &mk(AUDIT_ARCH_AARCH64, 0, [0; 6])) != Ok(80) {
        return false;
    }

    // 3. JGT, JGE, JSET, JA, and MUL/DIV/MOD + BPF_H/BPF_B sub-word reads.
    let jmp_prog = [
        // [0] args[0] low u32 = 0x1234_5678
        SockFilter::stmt(BPF_LD | BPF_H | BPF_ABS, 16), // 0x5678
        // [1] JGT 0x5677 -> true (+0 -> [2]), false (+4 -> [6])
        SockFilter::jump(BPF_JMP | BPF_JGT | BPF_K, 0x5677, 0, 4),
        // [2] A = byte at offset 16 = 0x78
        SockFilter::stmt(BPF_LD | BPF_B | BPF_ABS, 16),
        // [3] JGE 0x78 -> true (+0 -> [4]), false (+2 -> [6])
        SockFilter::jump(BPF_JMP | BPF_JGE | BPF_K, 0x78, 0, 2),
        // [4] JSET 0x08 -> true (+2 -> [7]), false (+1 -> [6])
        SockFilter::jump(BPF_JMP | BPF_JSET | BPF_K, 0x08, 2, 1),
        // [5] unreachable JA to [6]
        SockFilter::jump(BPF_JMP | BPF_JA, 0, 0, 0),
        // [6] fail return
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_THREAD),
        // [7] ((A * 2) / 4) % 50 => ((120 * 2) / 4) % 50 = 60 % 50 = 10
        SockFilter::stmt(BPF_ALU | BPF_MUL | BPF_K, 2),
        SockFilter::stmt(BPF_ALU | BPF_DIV | BPF_K, 4),
        SockFilter::stmt(BPF_ALU | BPF_MOD | BPF_K, 50),
        SockFilter::stmt(BPF_RET | BPF_A, 0),
    ];
    if eval_program(&jmp_prog, &mk(AUDIT_ARCH_AARCH64, 0, [0x1234_5678, 0, 0, 0, 0, 0])) != Ok(10) {
        return false;
    }

    // 4. Runtime division by zero via X register returns Err(DivByZero) safely.
    let div_zero_x = [
        SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 42),
        SockFilter::stmt(BPF_LDX | BPF_W | BPF_IMM, 0),
        SockFilter::stmt(BPF_ALU | BPF_DIV | BPF_X, 0),
        SockFilter::stmt(BPF_RET | BPF_A, 0),
    ];
    if eval_program(&div_zero_x, &mk(AUDIT_ARCH_AARCH64, 0, [0; 6])) != Err(SeccompError::DivByZero)
    {
        return false;
    }

    // 5. Stacked filters: strictest verdict wins and preserves lower 16-bit data.
    let mut stack: SeccompFilterStack<8, 64> = SeccompFilterStack::new();
    let f_log = [SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_LOG)];
    let f_errno_eperm = [SockFilter::stmt(BPF_RET | BPF_K, seccomp_ret_errno(EPERM))];
    let f_errno_eacces = [SockFilter::stmt(BPF_RET | BPF_K, seccomp_ret_errno(EACCES))];
    let f_kill_thread = [SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_THREAD)];
    let f_kill_proc = [SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS)];

    let sample = mk(AUDIT_ARCH_AARCH64, SYS_READ as i32, [0; 6]);
    if stack.evaluate(&sample) != SECCOMP_RET_ALLOW {
        return false;
    }
    if stack.push_filter(&f_log).is_err() || stack.evaluate(&sample) != SECCOMP_RET_LOG {
        return false;
    }
    // ERRNO(EPERM) is stricter than LOG.
    if stack.push_filter(&f_errno_eperm).is_err()
        || stack.evaluate(&sample) != seccomp_ret_errno(EPERM)
    {
        return false;
    }
    // Equal action rank keeps newest filter's errno data (EACCES).
    if stack.push_filter(&f_errno_eacces).is_err()
        || stack.evaluate(&sample) != seccomp_ret_errno(EACCES)
    {
        return false;
    }
    // KILL_THREAD beats ERRNO.
    if stack.push_filter(&f_kill_thread).is_err()
        || stack.evaluate(&sample) != SECCOMP_RET_KILL_THREAD
    {
        return false;
    }
    // KILL_PROCESS beats KILL_THREAD.
    if stack.push_filter(&f_kill_proc).is_err()
        || stack.evaluate(&sample) != SECCOMP_RET_KILL_PROCESS
    {
        return false;
    }

    // 6. Validator rejections: backward jump, OOB jump, missing BPF_RET,
    //    empty program, div-by-zero immediate, unaligned/OOB BPF_ABS, bad MEM slot.
    let backward_ja = [
        SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 1),
        SockFilter::jump(BPF_JMP | BPF_JA, u32::MAX, 0, 0),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    if validate_program(&backward_ja) != Err(SeccompError::BackwardJump) {
        return false;
    }

    let oob_jump = [
        SockFilter::jump(BPF_JMP | BPF_JEQ | BPF_K, 1, 5, 0),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    if validate_program(&oob_jump) != Err(SeccompError::JumpOutOfBounds) {
        return false;
    }

    let missing_ret = [SockFilter::stmt(BPF_LD | BPF_W | BPF_IMM, 0)];
    if validate_program(&missing_ret) != Err(SeccompError::MissingReturn) {
        return false;
    }

    if validate_program(&[]) != Err(SeccompError::EmptyProgram) {
        return false;
    }

    let div_zero_k = [
        SockFilter::stmt(BPF_ALU | BPF_DIV | BPF_K, 0),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    if validate_program(&div_zero_k) != Err(SeccompError::DivByZero) {
        return false;
    }

    let oob_abs = [
        SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, SECCOMP_DATA_LEN as u32),
        SockFilter::stmt(BPF_RET | BPF_A, 0),
    ];
    if validate_program(&oob_abs) != Err(SeccompError::InvalidDataOffset) {
        return false;
    }

    let unaligned_abs = [
        SockFilter::stmt(BPF_LD | BPF_W | BPF_ABS, 2),
        SockFilter::stmt(BPF_RET | BPF_A, 0),
    ];
    if validate_program(&unaligned_abs) != Err(SeccompError::UnalignedDataAccess) {
        return false;
    }

    let bad_mem = [
        SockFilter::stmt(BPF_ST, BPF_MEMWORDS as u32),
        SockFilter::stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    ];
    validate_program(&bad_mem) == Err(SeccompError::InvalidMemIndex)
}
