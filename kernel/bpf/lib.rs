//! eBPF core: instruction set, load-time verifier, interpreter, maps and the
//! reference-counted object registry behind `bpf(2)`.
//!
//! Memory safety does not rest on the verifier. Programs never see kernel
//! addresses: every pointer is a tagged virtual value and every load or store
//! is bounds-checked by the interpreter. The verifier rejects malformed
//! programs, uninitialised register reads and backward jumps, so execution
//! always terminates. A program that faults returns `0`, which every attach
//! point treats as "drop" or "deny".
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

// Opcode and helper constants keep their uapi names, which are their docs.
#[allow(missing_docs)]
#[path = "../../include/uapi/linux/bpf.rs"]
pub mod insn;
#[path = "core.rs"]
mod interp;
mod map;
mod registry;
mod verifier;

#[cfg(test)]
mod tests;

pub use insn::Insn;
pub use interp::{run, Env, Fault};
pub use map::{Map, MapStore, MapType, BPF_ANY, BPF_EXIST, BPF_NOEXIST};
pub use registry::{ObjRef, Program, Registry};
pub use verifier::{verify, VerifyError};

/// Errors returned by map and registry operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfError {
    /// Malformed argument or unsupported type (`EINVAL`).
    Invalid,
    /// Element or object does not exist (`ENOENT`).
    NotFound,
    /// Element already exists (`EEXIST`).
    Exists,
    /// Size or entry count over the limit (`E2BIG`).
    TooBig,
    /// Object table or memory budget exhausted (`ENOMEM`).
    NoMemory,
}

/// Supported program types (Linux `enum bpf_prog_type` values).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgType {
    /// `BPF_PROG_TYPE_SOCKET_FILTER`.
    SocketFilter,
    /// `BPF_PROG_TYPE_CGROUP_SKB`.
    CgroupSkb,
    /// `BPF_PROG_TYPE_CGROUP_SOCK`.
    CgroupSock,
}

impl ProgType {
    /// Decodes the userspace program type number.
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            1 => Some(Self::SocketFilter),
            8 => Some(Self::CgroupSkb),
            9 => Some(Self::CgroupSock),
            _ => None,
        }
    }

    /// Whether the program runs on packet data.
    pub const fn has_packet(self) -> bool {
        matches!(self, Self::SocketFilter | Self::CgroupSkb)
    }
}

/// Size of the read-only context handed to programs.
///
/// Offsets follow `struct __sk_buff` (`len` 0, `protocol` 16) for packet
/// programs and `struct bpf_sock` (`family` 4, `type` 8, `protocol` 12) for
/// socket programs.
pub const CTX_SIZE: usize = 192;
