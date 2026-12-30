//! Standalone x86-64 UEFI bring-up binary root (`rusnux-boot-x86`, `BOOTX64`).
//!
//! Packaged in `init/x86_64/Cargo.toml` outside `rusnux-arch-x86` to keep the
//! architecture HAL acyclic so x86-64 boot images can link `rusnux-kernel-core`.
#![no_std]
#![no_main]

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
