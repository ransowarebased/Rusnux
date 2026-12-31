#![no_std]
//! ARM64 early memory discovery and PMM-backed identity paging.

extern crate alloc;

pub mod init;
pub mod paging;
pub mod ptdump;
