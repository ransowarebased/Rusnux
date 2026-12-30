#![no_std]
//! Generic character devices and ChaCha20 CSPRNG (`drivers/char`).

extern crate alloc;

#[cfg(feature = "qcom")]
pub mod adsprpc;
pub mod getrandom;
pub mod mem;
pub mod random;
