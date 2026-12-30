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
        FN_MAP_LOOKUP_ELEM | FN_MAP_DELETE_ELEM => Some(2),
        FN_MAP_UPDATE_ELEM => Some(4),
        FN_KTIME_GET_NS | FN_GET_SMP_PROCESSOR_ID => Some(0),
        FN_GET_CURRENT_PID_TGID | FN_GET_CURRENT_UID_GID | FN_GET_CURRENT_CGROUP_ID => Some(0),
        FN_TRACE_PRINTK => Some(2),
        FN_SKB_LOAD_BYTES if packet => Some(4),
        FN_GET_SOCKET_COOKIE | FN_GET_SOCKET_UID => Some(1),
        _ => None,
    }
}

/// Verifies `prog`. `map_ok` reports whether a map descriptor is valid.
pub fn verify(
    prog: &[Insn],
    ptype: ProgType,
    map_ok: &dyn Fn(i32) -> bool,
) -> Result<(), VerifyError> {
    let err = |pc, reason| Err(VerifyError { pc, reason });
    let n = prog.len();
    if n == 0 || n > MAX_INSNS {
        return err(0, "bad program length");
    }

    // Mark the second slot of every LD_IMM64 so no jump can land in it.
    let mut second = vec![false; n];
    let mut pc = 0;
    while pc < n {
        if prog[pc].code == LD_IMM64 {
            if pc + 1 >= n {
                return err(pc, "truncated ld_imm64");
            }
            let hi = prog[pc + 1];
            if hi.code != 0 || hi.dst != 0 || hi.src != 0 || hi.off != 0 {
                return err(pc + 1, "bad ld_imm64 second slot");
            }
            second[pc + 1] = true;
            pc += 2;
        } else {
            pc += 1;
        }
    }

    // Initialised-register mask per instruction; None means unreachable.
    let mut state = vec![None::<u16>; n];
    state[0] = Some((1 << 1) | (1 << R10));

    for pc in 0..n {
        if second[pc] {
            continue;
        }
        let Some(mut regs) = state[pc] else {
            return err(pc, "unreachable instruction");
        };
        let i = prog[pc];
        if i.dst > R10 || i.src > R10 {
            return err(pc, "invalid register");
        }
        let read = |regs: u16, r: u8| {
            if regs & (1 << r) == 0 {
                err(pc, "read of uninitialised register")
            } else {
                Ok(())
            }
        };
        let write = |regs: &mut u16, r: u8| {
            if r == R10 {
                return err(pc, "frame pointer is read only");
            }
            *regs |= 1 << r;
            Ok(())
        };

        let mut next = Some(pc + 1);
        let mut branch = None;
        match i.code & 0x07 {
            class @ (ALU | ALU64) => {
                let op = i.code & 0xf0;
                let from_reg = i.code & X != 0;
                if op > END {
                    return err(pc, "unknown alu operation");
                }
                if op == END {
                    if class != ALU || !matches!(i.imm, 16 | 32 | 64) {
                        return err(pc, "bad byte swap");
                    }
                    read(regs, i.dst)?;
                } else if op == NEG {
                    if from_reg {
                        return err(pc, "bad neg");
                    }
                    read(regs, i.dst)?;
                } else {
                    if from_reg {
                        read(regs, i.src)?;
                    } else if matches!(op, DIV | MOD) && i.imm == 0 {
                        return err(pc, "division by zero");
                    } else if matches!(op, LSH | RSH | ARSH) {
                        let width = if class == ALU64 { 64 } else { 32 };
                        if i.imm < 0 || i.imm >= width {
                            return err(pc, "invalid shift");
                        }
                    }
                    if op != MOV {
                        read(regs, i.dst)?;
                    }
                }
                write(&mut regs, i.dst)?;
            }
            LDX => {
                if i.code & 0xe0 != MEM {
                    return err(pc, "unknown load mode");
                }
                read(regs, i.src)?;
                write(&mut regs, i.dst)?;
            }
            ST => {
                if i.code & 0xe0 != MEM {
                    return err(pc, "unknown store mode");
                }
                read(regs, i.dst)?;
            }
            STX => {
                let mode = i.code & 0xe0;
                let size = i.code & 0x18;
                if mode != MEM && !(mode == XADD && matches!(size, W | DW) && i.imm == 0) {
                    return err(pc, "unknown store mode");
                }
                read(regs, i.dst)?;
                read(regs, i.src)?;
            }
            LD => {
                if i.code == LD_IMM64 {
                    match i.src {
                        0 => {}
                        PSEUDO_MAP_FD if map_ok(i.imm) => {}
                        PSEUDO_MAP_FD => return err(pc, "bad map fd"),
                        _ => return err(pc, "bad ld_imm64 source"),
                    }
                    write(&mut regs, i.dst)?;
                    next = Some(pc + 2);
                } else {
                    let mode = i.code & 0xe0;
                    if !matches!(mode, ABS | IND) || i.code & 0x18 == DW || !ptype.has_packet() {
                        return err(pc, "packet load not allowed");
                    }
                    // Linux requires the context in r6 for these.
                    read(regs, 6)?;
                    if mode == IND {
                        read(regs, i.src)?;
                    }
                    regs &= !CALLER_SAVED;
                    regs |= 1;
                }
            }
            class @ (JMP | JMP32) => {
                let op = i.code & 0xf0;
                match op {
                    EXIT if class == JMP => {
                        read(regs, 0)?;
                        next = None;
                    }
                    CALL if class == JMP => {
                        if i.src != 0 {
                            return err(pc, "only helper calls are supported");
                        }
                        let Some(args) = helper_allowed(i.imm, ptype) else {
                            return err(pc, "helper not available");
                        };
                        for r in 1..=args {
                            read(regs, r)?;
                        }
                        regs &= !CALLER_SAVED;
                        regs |= 1;
                    }
                    _ => {
                        if op > JSLE || matches!(op, CALL | EXIT) {
                            return err(pc, "unknown jump");
                        }
                        if i.off < 0 {
                            return err(pc, "backward jump");
                        }
                        let target = pc + 1 + i.off as usize;
                        if target >= n || second[target] {
                            return err(pc, "jump out of range");
                        }
                        if op == JA {
                            if class != JMP {
                                return err(pc, "unknown jump");
                            }
                            next = Some(target);
                        } else {
                            read(regs, i.dst)?;
                            if i.code & X != 0 {
                                read(regs, i.src)?;
                            }
                            branch = Some(target);
                        }
                    }
                }
            }
            _ => return err(pc, "unknown class"),
        }

        for succ in next.into_iter().chain(branch) {
            if succ >= n {
                return err(pc, "falls off the end");
            }
            state[succ] = Some(state[succ].map_or(regs, |old| old & regs));
        }
    }
    Ok(())
}
