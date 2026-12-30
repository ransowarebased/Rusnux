//! Miscellaneous input drivers (`drivers/input/misc`).
//
// `reset_keys.rs` is compiled by `rusnux-kernel-core`, not this crate.
// `qti-haptics.rs` retains its upstream hyphenated filename, so `#[path]` is kept here.

#[path = "qti-haptics.rs"]
mod qti_haptics;

pub use qti_haptics::*;
