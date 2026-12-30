//! Framebuffer device drivers and console core.

mod core;
pub mod simplefb;

pub use self::core::fbcon;
