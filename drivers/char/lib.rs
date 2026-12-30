#![no_std]
//! Generic character devices and ChaCha20 CSPRNG (`drivers/char`).

extern crate alloc;

pub mod mem;
pub mod random;
