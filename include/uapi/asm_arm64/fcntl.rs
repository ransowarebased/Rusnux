//! `open` flags with ARM64-specific values. The rest is `asm-generic`.

pub use crate::asm_generic::fcntl::*;

pub const O_DIRECTORY: i32 = 0o40_000;
pub const O_NOFOLLOW: i32 = 0o100_000;
pub const O_DIRECT: i32 = 0o200_000;
pub const O_LARGEFILE: i32 = 0o400_000;
