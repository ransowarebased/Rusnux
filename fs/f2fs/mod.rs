//! Read-only `f2fs` superblock inspection.

// Linux `super.c`; `super` is a keyword, so the module is `superblock`.
mod superblock;

pub use superblock::*;
