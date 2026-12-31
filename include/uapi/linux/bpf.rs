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

// Instruction classes (bits 2..0 of `Insn::code`).
/// Non-standard 64-bit immediate and packet load instructions (`BPF_LD`).
pub const LD: u8 = 0x00;
/// Load from register-relative memory (`BPF_LDX`).
pub const LDX: u8 = 0x01;
/// Store immediate value to register-relative memory (`BPF_ST`).
pub const ST: u8 = 0x02;
/// Store register value to register-relative memory (`BPF_STX`).
pub const STX: u8 = 0x03;
/// 32-bit arithmetic and logic operations (`BPF_ALU`).
pub const ALU: u8 = 0x04;
/// 64-bit conditional/unconditional jump, call, and exit (`BPF_JMP`).
pub const JMP: u8 = 0x05;
/// 32-bit conditional jump operations (`BPF_JMP32`).
pub const JMP32: u8 = 0x06;
/// 64-bit arithmetic and logic operations (`BPF_ALU64`).
pub const ALU64: u8 = 0x07;

// Load/store sizes (bits 4..3) and addressing modes (bits 7..5) of `Insn::code`.
/// 32-bit word operand size (`BPF_W`).
pub const W: u8 = 0x00;
/// 16-bit half-word operand size (`BPF_H`).
pub const H: u8 = 0x08;
/// 8-bit byte operand size (`BPF_B`).
pub const B: u8 = 0x10;
/// 64-bit double-word operand size (`BPF_DW`).
pub const DW: u8 = 0x18;
/// Immediate operand addressing mode (`BPF_IMM`).
pub const IMM: u8 = 0x00;
/// Absolute packet offset load mode (`BPF_ABS`).
pub const ABS: u8 = 0x20;
/// Indirect (register + imm) packet offset load mode (`BPF_IND`).
pub const IND: u8 = 0x40;
/// Register-relative memory addressing mode (`BPF_MEM`).
pub const MEM: u8 = 0x60;
/// Exclusive atomic add mode (`BPF_XADD`).
pub const XADD: u8 = 0xc0;

// Operand source (bit 3 of `Insn::code`).
/// Use 32-bit signed immediate `Insn::imm` as source operand (`BPF_K`).
pub const K: u8 = 0x00;
/// Use source register `Insn::src` as source operand (`BPF_X`).
pub const X: u8 = 0x08;

// ALU operations (bits 7..4 of `Insn::code`).
/// Integer addition (`dst += src`).
pub const ADD: u8 = 0x00;
/// Integer subtraction (`dst -= src`).
pub const SUB: u8 = 0x10;
/// Integer multiplication (`dst *= src`).
pub const MUL: u8 = 0x20;
/// Unsigned integer division (`dst /= src`).
pub const DIV: u8 = 0x30;
/// Bitwise OR (`dst |= src`).
pub const OR: u8 = 0x40;
/// Bitwise AND (`dst &= src`).
pub const AND: u8 = 0x50;
/// Logical left shift (`dst <<= src`).
pub const LSH: u8 = 0x60;
/// Logical right shift (`dst >>= src`).
pub const RSH: u8 = 0x70;
/// Two's-complement negation (`dst = -dst`).
pub const NEG: u8 = 0x80;
/// Unsigned integer remainder (`dst %= src`).
pub const MOD: u8 = 0x90;
/// Bitwise XOR (`dst ^= src`).
pub const XOR: u8 = 0xa0;
/// Move operand (`dst = src`).
pub const MOV: u8 = 0xb0;
/// Arithmetic (sign-extending) right shift (`dst >>= src`).
pub const ARSH: u8 = 0xc0;
/// Byte-swap endianness conversion (`BPF_END`).
pub const END: u8 = 0xd0;

// Jump operations (bits 7..4 of `Insn::code`).
/// Unconditional relative jump (`pc += off`).
pub const JA: u8 = 0x00;
/// Jump if equal (`dst == src`).
pub const JEQ: u8 = 0x10;
/// Jump if unsigned greater than (`dst > src`).
pub const JGT: u8 = 0x20;
/// Jump if unsigned greater or equal (`dst >= src`).
pub const JGE: u8 = 0x30;
/// Jump if bitwise AND is non-zero (`dst & src != 0`).
pub const JSET: u8 = 0x40;
/// Jump if not equal (`dst != src`).
pub const JNE: u8 = 0x50;
/// Jump if signed greater than (`dst s> src`).
pub const JSGT: u8 = 0x60;
/// Jump if signed greater or equal (`dst s>= src`).
pub const JSGE: u8 = 0x70;
/// Call helper function identified by `Insn::imm`.
pub const CALL: u8 = 0x80;
/// Return from eBPF program with `r0`.
pub const EXIT: u8 = 0x90;
/// Jump if unsigned less than (`dst < src`).
pub const JLT: u8 = 0xa0;
/// Jump if unsigned less or equal (`dst <= src`).
pub const JLE: u8 = 0xb0;
/// Jump if signed less than (`dst s< src`).
pub const JSLT: u8 = 0xc0;
/// Jump if signed less or equal (`dst s<= src`).
pub const JSLE: u8 = 0xd0;

/// `LD_IMM64` opcode (occupies two slots).
pub const LD_IMM64: u8 = LD | IMM | DW;
/// `src` value marking an `LD_IMM64` immediate as a map file descriptor.
pub const PSEUDO_MAP_FD: u8 = 1;

/// Maximum program length accepted by the verifier.
pub const MAX_INSNS: usize = 4096;
/// Program stack size in bytes.
pub const STACK_SIZE: usize = 512;

// Helper function identifiers (`bpf_func_id`).
/// Look up an element by key in a BPF map.
pub const FN_MAP_LOOKUP_ELEM: i32 = 1;
/// Add or update an element in a BPF map.
pub const FN_MAP_UPDATE_ELEM: i32 = 2;
/// Delete an element by key from a BPF map.
pub const FN_MAP_DELETE_ELEM: i32 = 3;
/// Return monotonic time since boot in nanoseconds.
pub const FN_KTIME_GET_NS: i32 = 5;
/// Emit a formatted trace message for debugging.
pub const FN_TRACE_PRINTK: i32 = 6;
/// Return the current CPU index.
pub const FN_GET_SMP_PROCESSOR_ID: i32 = 8;
/// Return `(tgid << 32) | pid` for the current task.
pub const FN_GET_CURRENT_PID_TGID: i32 = 14;
/// Return `(gid << 32) | uid` for the current task.
pub const FN_GET_CURRENT_UID_GID: i32 = 15;
/// Copy bytes from a socket buffer starting at an offset.
pub const FN_SKB_LOAD_BYTES: i32 = 26;
/// Return a stable unique cookie for a socket.
pub const FN_GET_SOCKET_COOKIE: i32 = 46;
/// Return the owning UID of a socket.
pub const FN_GET_SOCKET_UID: i32 = 47;
/// Return the cgroup v2 ID of the current task.
pub const FN_GET_CURRENT_CGROUP_ID: i32 = 80;
