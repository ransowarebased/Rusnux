//! Standalone x86-64 UEFI bring-up binary root (`arch/x86/boot_entry.rs`).
//!
//! Wiring `boot/efi.rs`, `entry`, `kernel`, and `mm` from `arch/x86/` keeps all
//! module paths downward with zero cross-directory `../` `#[path]` directives.
#![no_std]
#![no_main]
#![allow(unsafe_op_in_unsafe_fn, missing_docs, clippy::all)]

#[cfg(feature = "disk-root")]
extern crate alloc;
#[path = "boot/efi.rs"]
mod efi;
#[cfg(feature = "userspace")]
mod entry;
#[cfg(feature = "userspace")]
mod kernel;
#[cfg(feature = "userspace")]
mod mm;
#[cfg(feature = "disk-root")]
#[path = "pci/direct.rs"]
mod pci;

#[cfg(feature = "userspace")]
pub(crate) use efi::{halt, hex, out, serial};
