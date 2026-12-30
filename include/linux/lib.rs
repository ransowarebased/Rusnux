#![no_std]
//! Kernel-internal headers (`include/linux`): the types and operation traits
//! that let subsystem crates call each other without depending on each other.
//!
//! `sched.rs` in this directory is still built by the kernel crate, which owns
//! the syscall runtime.

pub mod bus;
/// Boot console registry, available on the kernel target only.
#[cfg(target_arch = "aarch64")]
pub mod console;
pub mod input;
pub mod net_error;
pub mod socket;
pub mod syscalls;
