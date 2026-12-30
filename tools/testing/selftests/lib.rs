#![no_std]
//! Boot-time checks built against the kernel's public interfaces.

#[cfg(feature = "selftests")]
extern crate alloc;

#[cfg(feature = "selftests")]
mod devices;
#[cfg(feature = "selftests")]
mod futex;
#[cfg(feature = "selftests")]
pub mod kernel;
#[cfg(feature = "selftests")]
pub mod syscalls;
pub mod watchdog;
