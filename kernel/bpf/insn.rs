//! eBPF instruction encoding (Linux `include/uapi/linux/bpf.h` wire format).

/// One 8-byte eBPF instruction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Insn {
    /// Operation code.
    pub code: u8,
    /// Destination register.
    pub dst: u8,
    /// Source register.
    pub src: u8,
    /// Signed jump or memory offset.
    pub off: i16,
    /// Signed immediate.
    pub imm: i32,
}

impl Insn {
    /// Builds an instruction from its fields.
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self { code, dst, src, off, imm }
    }

    /// Decodes the little-endian userspace layout.
    pub const fn from_bytes(b: [u8; 8]) -> Self {
        Self {
            code: b[0],
            dst: b[1] & 0x0f,
            src: b[1] >> 4,
            off: i16::from_le_bytes([b[2], b[3]]),
            imm: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }
}

// Instruction classes.
pub const LD: u8 = 0x00;
pub const LDX: u8 = 0x01;
pub const ST: u8 = 0x02;
pub const STX: u8 = 0x03;
pub const ALU: u8 = 0x04;
pub const JMP: u8 = 0x05;
pub const JMP32: u8 = 0x06;
pub const ALU64: u8 = 0x07;

// Load/store sizes and modes.
pub const W: u8 = 0x00;
pub const H: u8 = 0x08;
pub const B: u8 = 0x10;
pub const DW: u8 = 0x18;
pub const IMM: u8 = 0x00;
pub const ABS: u8 = 0x20;
pub const IND: u8 = 0x40;
pub const MEM: u8 = 0x60;
pub const XADD: u8 = 0xc0;

// Operand source.
pub const K: u8 = 0x00;
pub const X: u8 = 0x08;

// ALU operations.
pub const ADD: u8 = 0x00;
pub const SUB: u8 = 0x10;
pub const MUL: u8 = 0x20;
pub const DIV: u8 = 0x30;
pub const OR: u8 = 0x40;
pub const AND: u8 = 0x50;
pub const LSH: u8 = 0x60;
pub const RSH: u8 = 0x70;
pub const NEG: u8 = 0x80;
pub const MOD: u8 = 0x90;
pub const XOR: u8 = 0xa0;
pub const MOV: u8 = 0xb0;
pub const ARSH: u8 = 0xc0;
pub const END: u8 = 0xd0;

// Jump operations.
pub const JA: u8 = 0x00;
pub const JEQ: u8 = 0x10;
pub const JGT: u8 = 0x20;
pub const JGE: u8 = 0x30;
pub const JSET: u8 = 0x40;
pub const JNE: u8 = 0x50;
pub const JSGT: u8 = 0x60;
pub const JSGE: u8 = 0x70;
pub const CALL: u8 = 0x80;
pub const EXIT: u8 = 0x90;
pub const JLT: u8 = 0xa0;
pub const JLE: u8 = 0xb0;
pub const JSLT: u8 = 0xc0;
pub const JSLE: u8 = 0xd0;

/// `LD_IMM64` opcode (occupies two slots).
pub const LD_IMM64: u8 = LD | IMM | DW;
/// `src` value marking an `LD_IMM64` immediate as a map file descriptor.
pub const PSEUDO_MAP_FD: u8 = 1;

/// Maximum program length accepted by the verifier.
pub const MAX_INSNS: usize = 4096;
/// Program stack size in bytes.
pub const STACK_SIZE: usize = 512;

// Helper function identifiers.
pub const FN_MAP_LOOKUP_ELEM: i32 = 1;
pub const FN_MAP_UPDATE_ELEM: i32 = 2;
pub const FN_MAP_DELETE_ELEM: i32 = 3;
pub const FN_KTIME_GET_NS: i32 = 5;
pub const FN_TRACE_PRINTK: i32 = 6;
pub const FN_GET_SMP_PROCESSOR_ID: i32 = 8;
pub const FN_GET_CURRENT_PID_TGID: i32 = 14;
pub const FN_GET_CURRENT_UID_GID: i32 = 15;
pub const FN_SKB_LOAD_BYTES: i32 = 26;
pub const FN_GET_SOCKET_COOKIE: i32 = 46;
pub const FN_GET_SOCKET_UID: i32 = 47;
pub const FN_GET_CURRENT_CGROUP_ID: i32 = 80;
