#![no_std]
//! Flattened Device Tree (FDT/DTB) parser, address translation, and generic
//! platform matching (`drivers/of`).

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod fdt;
#[cfg(feature = "alloc")]
pub mod kobj;
pub mod platform;
