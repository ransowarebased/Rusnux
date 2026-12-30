#![no_std]
//! Kernel-internal headers (`include/linux`): the types and operation traits
//! that let subsystem crates call each other without depending on each other.

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod bus;
#[cfg(feature = "alloc")]
pub mod char_dev;
/// Boot console registry.
pub mod console;
#[cfg(feature = "alloc")]
pub mod fdtable;
#[cfg(feature = "alloc")]
pub mod file;
#[cfg(feature = "alloc")]
pub mod fs;
pub mod input;
pub mod net;
pub mod net_error;
pub mod sched;
pub mod socket;
pub mod syscalls;
pub mod uaccess;
#[cfg(feature = "alloc")]
pub mod uio;
#[cfg(feature = "alloc")]
pub mod vfs;
