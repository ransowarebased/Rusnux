//! Read-only `f2fs` superblock inspection.

// `super` is a keyword, so the module cannot carry the file name.
#[path = "super.rs"]
mod superblock;

pub use superblock::*;
