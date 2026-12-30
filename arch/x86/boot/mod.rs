//! x86-64 UEFI boot handoff.

mod efi;

#[cfg(feature = "userspace")]
pub(crate) use efi::{halt, hex, out, serial};
