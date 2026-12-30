#![no_std]
//! Kernel-internal headers (`include/linux`): the types and operation traits
//! that let subsystem crates call each other without depending on each other.

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod bus;
/// Boot console registry.
pub mod console;
#[cfg(feature = "alloc")]
pub mod fs;
pub mod input;
pub mod net;
pub mod net_error;
pub mod sched;
pub mod socket;
pub mod syscalls;
#[cfg(feature = "alloc")]
pub mod vfs;
