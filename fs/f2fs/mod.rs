//! Read-only `f2fs` superblock inspection.

// `super` is a Rust keyword, so keep `#[path]` local to this directory.
#[path = "super.rs"]
mod superblock;

pub use superblock::*;
