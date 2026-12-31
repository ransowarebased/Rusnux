//! Crate root of `BOOTX64.EFI`, the x86-64 UEFI boot image.
//!
//! A package of its own (`boot/Cargo.toml`), apart from `rusnux-arch-x86`, so
//! the image can link `rusnux-kernel-core` and the crates that depend on the
//! architecture HAL.
#![no_std]
#![no_main]

#[cfg(feature = "userspace")]
extern crate alloc;

mod boot {
    pub(crate) mod main;
    pub(crate) mod tty;
}
#[cfg(feature = "userspace")]
mod kernel;
#[cfg(feature = "userspace")]
mod mm {
    pub(crate) mod init;
}
#[cfg(feature = "disk-root")]
mod pci;

#[cfg(feature = "userspace")]
pub(crate) use boot::tty::hex;
pub(crate) use boot::tty::serial;
pub(crate) use rusnux_arch_x86::power::park_cpu as halt;
