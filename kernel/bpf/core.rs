//! Interpreter over a tagged virtual address space.

use alloc::vec::Vec;

use crate::insn::*;
use crate::map::{MapStore, BPF_ANY};

const STACK_BASE: u64 = 0x1000_0000_0000;
const CTX_BASE: u64 = 0x2000_0000_0000;
const VALUE_BASE: u64 = 0x4000_0000_0000;
const MAP_BASE: u64 = 0x7000_0000_0000;
const HANDLE_SHIFT: u32 = 24;

/// Runtime fault: an access or instruction the program was not allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    /// Instruction index.
    pub pc: usize,
}

/// Kernel facts exposed through helpers.
pub trait Env {
    /// Monotonic nanoseconds.
    fn ktime_ns(&self) -> u64 {
        0
    }
    /// `tgid << 32 | pid` of the current task.
    fn pid_tgid(&self) -> u64 {
        0
    }
    /// `gid << 32 | uid` of the current task.
    fn uid_gid(&self) -> u64 {
        0
    }
    /// Cgroup v2 id of the current task.
    fn cgroup_id(&self) -> u64 {
        0
    }
    /// Stable identifier of the socket being filtered.
    fn socket_cookie(&self) -> u64 {
        0
    }
    /// Owner uid of the socket being filtered.
    fn socket_uid(&self) -> u32 {
        0
    }
    /// `bpf_trace_printk` sink.
    fn trace(&mut self, _message: &[u8]) {}
}

struct Vm<'a> {
    stack: [u8; STACK_SIZE],
    ctx: &'a [u8],
    packet: &'a [u8],
    maps: &'a mut dyn MapStore,
    // Elements handed out by map_lookup_elem during this run.
    values: Vec<(u32, Vec<u8>)>,
}

impl Vm<'_> {
    fn bytes(&mut self, addr: u64, len: usize) -> Option<&[u8]> {
        if (VALUE_BASE..MAP_BASE).contains(&addr) {
            return self.value_mut(addr, len).map(|s| &*s);
        }
        let (region, base): (&[u8], u64) = if (CTX_BASE..VALUE_BASE).contains(&addr) {
            (self.ctx, CTX_BASE)
        } else {
            (&self.stack, STACK_BASE)
        };
        let start = usize::try_from(addr.checked_sub(base)?).ok()?;
        region.get(start..start.checked_add(len)?)
    }

    fn value_mut(&mut self, addr: u64, len: usize) -> Option<&mut [u8]> {
        let rel = addr.checked_sub(VALUE_BASE)?;
        let (map, key) = self.values.get((rel >> HANDLE_SHIFT) as usize)?;
        let start = (rel & ((1 << HANDLE_SHIFT) - 1)) as usize;
        self.maps
            .value_mut(*map, key)?
            .get_mut(start..start.checked_add(len)?)
    }

    // The context is read only, so only stack and map values are writable.
    fn bytes_mut(&mut self, addr: u64, len: usize) -> Option<&mut [u8]> {
        if (VALUE_BASE..MAP_BASE).contains(&addr) {
            return self.value_mut(addr, len);
        }
        let start = usize::try_from(addr.checked_sub(STACK_BASE)?).ok()?;
        self.stack.get_mut(start..start.checked_add(len)?)
    }

    fn load(&mut self, addr: u64, len: usize) -> Option<u64> {
        let src = self.bytes(addr, len)?;
        let mut raw = [0u8; 8];
        raw[..len].copy_from_slice(src);
        Some(u64::from_le_bytes(raw))
    }

    fn store(&mut self, addr: u64, len: usize, value: u64) -> Option<()> {
        self.bytes_mut(addr, len)?
            .copy_from_slice(&value.to_le_bytes()[..len]);
        Some(())
    }

    fn copy_in(&mut self, addr: u64, len: usize) -> Option<Vec<u8>> {
        self.bytes(addr, len).map(<[u8]>::to_vec)
    }

    fn helper(&mut self, id: i32, r: &[u64; 11], env: &mut dyn Env) -> Option<u64> {
        const EINVAL: u64 = (-22i64).cast_unsigned();
        const ENOENT: u64 = (-2i64).cast_unsigned();
        const EFAULT: u64 = (-14i64).cast_unsigned();
        Some(match id {
            FN_MAP_LOOKUP_ELEM | FN_MAP_UPDATE_ELEM | FN_MAP_DELETE_ELEM => {
                let map = u32::try_from(r[1].checked_sub(MAP_BASE)?).ok()?;
                let (key_size, value_size) = self.maps.sizes(map)?;
                let key = self.copy_in(r[2], key_size)?;
                match id {
                    FN_MAP_LOOKUP_ELEM => {
                        if self.maps.value_mut(map, &key).is_none() {
                            0
                        } else {
                            let handle = self.values.len() as u64;
                            self.values.push((map, key));
                            VALUE_BASE + (handle << HANDLE_SHIFT)
                        }
                    }
                    FN_MAP_UPDATE_ELEM => {
                        let value = self.copy_in(r[3], value_size)?;
                        let flags = if r[4] > 2 { return Some(EINVAL) } else { r[4] };
                        let flags = if flags == 0 { BPF_ANY } else { flags };
                        match self.maps.update(map, &key, &value, flags) {
                            Ok(()) => 0,
                            Err(_) => EINVAL,
                        }
                    }
                    _ => match self.maps.delete(map, &key) {
                        Ok(()) => 0,
                        Err(_) => ENOENT,
                    },
                }
            }
            FN_KTIME_GET_NS => env.ktime_ns(),
            FN_GET_SMP_PROCESSOR_ID => 0,
            FN_GET_CURRENT_PID_TGID => env.pid_tgid(),
            FN_GET_CURRENT_UID_GID => env.uid_gid(),
            FN_GET_CURRENT_CGROUP_ID => env.cgroup_id(),
            FN_GET_SOCKET_COOKIE => env.socket_cookie(),
            FN_GET_SOCKET_UID => u64::from(env.socket_uid()),
            FN_TRACE_PRINTK => {
                let len = usize::try_from(r[2]).ok().filter(|&l| l <= STACK_SIZE)?;
                let text = self.copy_in(r[1], len)?;
                env.trace(&text);
                len as u64
            }
            FN_SKB_LOAD_BYTES => {
                let off = usize::try_from(r[2] as u32).ok()?;
                let len = usize::try_from(r[4]).ok().filter(|&l| l <= STACK_SIZE)?;
                let packet = self.packet;
                let src = off.checked_add(len).and_then(|end| packet.get(off..end));
                let dst = self.bytes_mut(r[3], len)?;
                match src {
                    Some(s) => {
                        dst.copy_from_slice(s);
                        0
                    }
                    None => {
                        dst.fill(0);
                        EFAULT
                    }
                }
            }
            _ => return None,
        })
    }
}

fn size_of_code(code: u8) -> usize {
    match code & 0x18 {
        B => 1,
        H => 2,
        W => 4,
        _ => 8,
    }
}

fn alu64(op: u8, d: u64, s: u64) -> u64 {
    match op {
        ADD => d.wrapping_add(s),
        SUB => d.wrapping_sub(s),
        MUL => d.wrapping_mul(s),
        DIV => d.checked_div(s).unwrap_or(0),
        MOD => d.checked_rem(s).unwrap_or(d),
        OR => d | s,
        AND => d & s,
        XOR => d ^ s,
        LSH => d << (s & 63),
        RSH => d >> (s & 63),
        ARSH => (d.cast_signed() >> (s & 63)).cast_unsigned(),
        NEG => d.wrapping_neg(),
        _ => s, // MOV
    }
}

fn alu32(op: u8, d: u32, s: u32) -> u32 {
    match op {
        DIV => d.checked_div(s).unwrap_or(0),
        MOD => d.checked_rem(s).unwrap_or(d),
        LSH => d << (s & 31),
        RSH => d >> (s & 31),
        ARSH => (d.cast_signed() >> (s & 31)).cast_unsigned(),
        _ => alu64(op, u64::from(d), u64::from(s)) as u32,
    }
}

fn taken(op: u8, d: u64, s: u64, sd: i64, ss: i64) -> bool {
    match op {
        JEQ => d == s,
        JNE => d != s,
        JGT => d > s,
        JGE => d >= s,
        JLT => d < s,
        JLE => d <= s,
        JSET => d & s != 0,
        JSGT => sd > ss,
        JSGE => sd >= ss,
        JSLT => sd < ss,
        JSLE => sd <= ss,
        _ => false,
    }
}

/// Runs `prog` and returns `r0`.
///
/// `LD_IMM64` instructions with `src == PSEUDO_MAP_FD` must already carry the
/// registry map id in `imm` (see [`crate::Registry::load_program`]).
pub fn run(
    prog: &[Insn],
    ctx: &[u8],
    packet: &[u8],
    maps: &mut dyn MapStore,
    env: &mut dyn Env,
) -> Result<u64, Fault> {
    let mut vm = Vm {
        stack: [0; STACK_SIZE],
        ctx,
        packet,
        maps,
        values: Vec::new(),
    };
    let mut r = [0u64; 11];
    r[1] = CTX_BASE;
    r[10] = STACK_BASE + STACK_SIZE as u64;
    let mut pc = 0usize;
    // Jumps only go forward, so no instruction runs twice.
    for _ in 0..=prog.len() {
        let fault = Fault { pc };
        let i = *prog.get(pc).ok_or(fault)?;
        let (dst, src) = (i.dst as usize, i.src as usize);
        if dst > 10 || src > 10 {
            return Err(fault);
        }
        let mut next = pc + 1;
        let op = i.code & 0xf0;
        match i.code & 0x07 {
            ALU64 => {
                let s = if i.code & X != 0 {
                    r[src]
                } else {
                    i64::from(i.imm).cast_unsigned()
                };
                r[dst] = alu64(op, r[dst], s);
            }
            ALU => {
                if op == END {
                    let big = i.code & X != 0;
                    r[dst] = match (i.imm, big) {
                        (16, true) => u64::from((r[dst] as u16).swap_bytes()),
                        (32, true) => u64::from((r[dst] as u32).swap_bytes()),
                        (64, true) => r[dst].swap_bytes(),
                        (16, false) => u64::from(r[dst] as u16),
                        (32, false) => u64::from(r[dst] as u32),
                        _ => r[dst],
                    };
                } else {
                    let s = if i.code & X != 0 {
                        r[src] as u32
                    } else {
                        i.imm.cast_unsigned()
                    };
                    r[dst] = u64::from(alu32(op, r[dst] as u32, s));
                }
            }
            LDX => {
                let addr = r[src].wrapping_add(i64::from(i.off).cast_unsigned());
                r[dst] = vm.load(addr, size_of_code(i.code)).ok_or(fault)?;
            }
            ST => {
                let addr = r[dst].wrapping_add(i64::from(i.off).cast_unsigned());
                vm.store(
                    addr,
                    size_of_code(i.code),
                    i64::from(i.imm).cast_unsigned(),
                )
                .ok_or(fault)?;
            }
            STX => {
                let addr = r[dst].wrapping_add(i64::from(i.off).cast_unsigned());
                let len = size_of_code(i.code);
                let value = if i.code & 0xe0 == XADD {
                    vm.load(addr, len).ok_or(fault)?.wrapping_add(r[src])
                } else {
                    r[src]
                };
                vm.store(addr, len, value).ok_or(fault)?;
            }
            LD => {
                if i.code == LD_IMM64 {
                    let hi = prog.get(pc + 1).ok_or(fault)?;
                    r[dst] = if i.src == PSEUDO_MAP_FD {
                        MAP_BASE + u64::from(i.imm.cast_unsigned())
                    } else {
                        u64::from(i.imm.cast_unsigned())
                            | (u64::from(hi.imm.cast_unsigned()) << 32)
                    };
                    next = pc + 2;
                } else {
                    let mut off = i64::from(i.imm);
                    if i.code & 0xe0 == IND {
                        off = off.wrapping_add(i64::from((r[src] as u32).cast_signed()));
                    }
                    let len = size_of_code(i.code);
                    let bytes = usize::try_from(off)
                        .ok()
                        .and_then(|o| packet.get(o..o.checked_add(len)?));
                    // Out-of-range packet loads end the program with 0.
                    let Some(bytes) = bytes else { return Ok(0) };
                    r[0] = bytes.iter().fold(0, |acc, &b| (acc << 8) | u64::from(b));
                    r[1..6].fill(0);
                }
            }
            class => match op {
                EXIT if class == JMP => return Ok(r[0]),
                CALL if class == JMP => {
                    r[0] = vm.helper(i.imm, &r, env).ok_or(fault)?;
                    r[1..6].fill(0);
                }
                JA => next = pc + 1 + usize::try_from(i.off).map_err(|_| fault)?,
                _ => {
                    let s = if i.code & X != 0 {
                        r[src]
                    } else {
                        i64::from(i.imm).cast_unsigned()
                    };
                    let hit = if class == JMP32 {
                        let (d, s) = (r[dst] as u32, s as u32);
                        taken(
                            op,
                            d.into(),
                            s.into(),
                            d.cast_signed().into(),
                            s.cast_signed().into(),
                        )
                    } else {
                        taken(op, r[dst], s, r[dst].cast_signed(), s.cast_signed())
                    };
                    if hit {
                        next = pc + 1 + usize::try_from(i.off).map_err(|_| fault)?;
                    }
                }
            },
        }
        pc = next;
    }
    Err(Fault { pc })
}
