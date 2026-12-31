//! Load-time checks.
//!
//! Jumps must go forward, so one pass in program order visits every
//! predecessor before its successors and register initialisation is exact.

use alloc::vec;

use crate::insn::*;
use crate::ProgType;

/// Why a program was rejected, and where.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyError {
    /// Instruction index.
    pub pc: usize,
    /// Static description, copied into the userspace log buffer.
    pub reason: &'static str,
}

const R10: u8 = 10;
const CALLER_SAVED: u16 = 0b11_1110;

fn helper_allowed(id: i32, ptype: ProgType) -> Option<u8> {
    // Returns the number of argument registers the helper reads.
    let packet = ptype.has_packet();
    match id {
        FN_MAP_LOOKUP_ELEM | FN_MAP_DELETE_ELEM | FN_TRACE_PRINTK => Some(2),
        FN_MAP_UPDATE_ELEM => Some(4),
        FN_KTIME_GET_NS
        | FN_GET_SMP_PROCESSOR_ID
        | FN_GET_CURRENT_PID_TGID
        | FN_GET_CURRENT_UID_GID
        | FN_GET_CURRENT_CGROUP_ID => Some(0),
        FN_SKB_LOAD_BYTES if packet => Some(4),
        FN_GET_SOCKET_COOKIE | FN_GET_SOCKET_UID => Some(1),
        _ => None,
    }
}

fn verify_err(pc: usize, reason: &'static str) -> VerifyError {
    VerifyError { pc, reason }
}

fn check_read(pc: usize, regs: u16, r: u8) -> Result<(), VerifyError> {
    if regs & (1 << r) == 0 {
        Err(verify_err(pc, "read of uninitialised register"))
    } else {
        Ok(())
    }
}

fn check_write(pc: usize, regs: &mut u16, r: u8) -> Result<(), VerifyError> {
    if r == R10 {
        return Err(verify_err(pc, "frame pointer is read only"));
    }
    *regs |= 1 << r;
    Ok(())
}

/// Marks the second slot of every `LD_IMM64` so no jump can land inside one.
fn mark_ld_imm64_slots(prog: &[Insn]) -> Result<alloc::vec::Vec<bool>, VerifyError> {
    let n = prog.len();
    let mut second = vec![false; n];
    let mut pc = 0;
    while pc < n {
        if prog[pc].code == LD_IMM64 {
            if pc + 1 >= n {
                return Err(verify_err(pc, "truncated ld_imm64"));
            }
            let hi = prog[pc + 1];
            if hi.code != 0 || hi.dst != 0 || hi.src != 0 || hi.off != 0 {
                return Err(verify_err(pc + 1, "bad ld_imm64 second slot"));
            }
            second[pc + 1] = true;
            pc += 2;
        } else {
            pc += 1;
        }
    }
    Ok(second)
}

fn check_alu_op(pc: usize, class: u8, i: Insn, regs: &mut u16) -> Result<(), VerifyError> {
    let op = i.code & 0xf0;
    let from_reg = i.code & X != 0;
    if op > END {
        return Err(verify_err(pc, "unknown alu operation"));
    }
    if op == END {
        if class != ALU || !matches!(i.imm, 16 | 32 | 64) {
            return Err(verify_err(pc, "bad byte swap"));
        }
        check_read(pc, *regs, i.dst)?;
    } else if op == NEG {
        if from_reg {
            return Err(verify_err(pc, "bad neg"));
        }
        check_read(pc, *regs, i.dst)?;
    } else {
        if from_reg {
            check_read(pc, *regs, i.src)?;
        } else if matches!(op, DIV | MOD) && i.imm == 0 {
            return Err(verify_err(pc, "division by zero"));
        } else if matches!(op, LSH | RSH | ARSH) {
            let width = if class == ALU64 { 64 } else { 32 };
            if i.imm < 0 || i.imm >= width {
                return Err(verify_err(pc, "invalid shift"));
            }
        }
        if op != MOV {
            check_read(pc, *regs, i.dst)?;
        }
    }
    check_write(pc, regs, i.dst)
}

fn check_ld_op(
    pc: usize,
    i: Insn,
    ptype: ProgType,
    regs: &mut u16,
    map_ok: &dyn Fn(i32) -> bool,
) -> Result<usize, VerifyError> {
    if i.code == LD_IMM64 {
        match i.src {
            0 => {}
            PSEUDO_MAP_FD if map_ok(i.imm) => {}
            PSEUDO_MAP_FD => return Err(verify_err(pc, "bad map fd")),
            _ => return Err(verify_err(pc, "bad ld_imm64 source")),
        }
        check_write(pc, regs, i.dst)?;
        return Ok(pc + 2);
    }
    let mode = i.code & 0xe0;
    if !matches!(mode, ABS | IND) || i.code & 0x18 == DW || !ptype.has_packet() {
        return Err(verify_err(pc, "packet load not allowed"));
    }
    // Linux requires the context in r6 for these.
    check_read(pc, *regs, 6)?;
    if mode == IND {
        check_read(pc, *regs, i.src)?;
    }
    *regs &= !CALLER_SAVED;
    *regs |= 1;
    Ok(pc + 1)
}

fn check_jmp_op(
    pc: usize,
    class: u8,
    i: Insn,
    ptype: ProgType,
    second: &[bool],
    regs: &mut u16,
) -> Result<(Option<usize>, Option<usize>), VerifyError> {
    let op = i.code & 0xf0;
    match op {
        EXIT if class == JMP => {
            check_read(pc, *regs, 0)?;
            Ok((None, None))
        }
        CALL if class == JMP => {
            if i.src != 0 {
                return Err(verify_err(pc, "only helper calls are supported"));
            }
            let Some(args) = helper_allowed(i.imm, ptype) else {
                return Err(verify_err(pc, "helper not available"));
            };
            for r in 1..=args {
                check_read(pc, *regs, r)?;
            }
            *regs &= !CALLER_SAVED;
            *regs |= 1;
            Ok((Some(pc + 1), None))
        }
        _ => {
            if op > JSLE || matches!(op, CALL | EXIT) {
                return Err(verify_err(pc, "unknown jump"));
            }
            let off = usize::try_from(i.off).map_err(|_| verify_err(pc, "backward jump"))?;
            let target = pc + 1 + off;
            if target >= second.len() || second[target] {
                return Err(verify_err(pc, "jump out of range"));
            }
            if op == JA {
                if class != JMP {
                    return Err(verify_err(pc, "unknown jump"));
                }
                return Ok((Some(target), None));
            }
            check_read(pc, *regs, i.dst)?;
            if i.code & X != 0 {
                check_read(pc, *regs, i.src)?;
            }
            Ok((Some(pc + 1), Some(target)))
        }
    }
}

/// Verifies `prog`. `map_ok` reports whether a map descriptor is valid.
pub fn verify(
    prog: &[Insn],
    ptype: ProgType,
    map_ok: &dyn Fn(i32) -> bool,
) -> Result<(), VerifyError> {
    let n = prog.len();
    if n == 0 || n > MAX_INSNS {
        return Err(verify_err(0, "bad program length"));
    }

    let second = mark_ld_imm64_slots(prog)?;

    // Initialised-register mask per instruction; None means unreachable.
    let mut state = vec![None::<u16>; n];
    state[0] = Some((1 << 1) | (1 << R10));

    for pc in 0..n {
        if second[pc] {
            continue;
        }
        let Some(mut regs) = state[pc] else {
            return Err(verify_err(pc, "unreachable instruction"));
        };
        let i = prog[pc];
        if i.dst > R10 || i.src > R10 {
            return Err(verify_err(pc, "invalid register"));
        }

        let (next, branch) = match i.code & 0x07 {
            class @ (ALU | ALU64) => {
                check_alu_op(pc, class, i, &mut regs)?;
                (Some(pc + 1), None)
            }
            LDX => {
                if i.code & 0xe0 != MEM {
                    return Err(verify_err(pc, "unknown load mode"));
                }
                check_read(pc, regs, i.src)?;
                check_write(pc, &mut regs, i.dst)?;
                (Some(pc + 1), None)
            }
            ST => {
                if i.code & 0xe0 != MEM {
                    return Err(verify_err(pc, "unknown store mode"));
                }
                check_read(pc, regs, i.dst)?;
                (Some(pc + 1), None)
            }
            STX => {
                let mode = i.code & 0xe0;
                let size = i.code & 0x18;
                if mode != MEM && !(mode == XADD && matches!(size, W | DW) && i.imm == 0) {
                    return Err(verify_err(pc, "unknown store mode"));
                }
                check_read(pc, regs, i.dst)?;
                check_read(pc, regs, i.src)?;
                (Some(pc + 1), None)
            }
            LD => (Some(check_ld_op(pc, i, ptype, &mut regs, map_ok)?), None),
            class @ (JMP | JMP32) => check_jmp_op(pc, class, i, ptype, &second, &mut regs)?,
            _ => return Err(verify_err(pc, "unknown class")),
        };

        for succ in next.into_iter().chain(branch) {
            if succ >= n {
                return Err(verify_err(pc, "falls off the end"));
            }
            state[succ] = Some(state[succ].map_or(regs, |old| old & regs));
        }
    }
    Ok(())
}
