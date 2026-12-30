#![no_std]
//! Driver core and `devtmpfs` (`drivers/base`).

extern crate alloc;

pub mod core;
pub mod devtmpfs;

pub use self::core::*;
