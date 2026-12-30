//! Synopsys DesignWare USB3 (`snps,dwc3`) core controller driver (`drivers/usb/dwc3`).
//
// `dwc3_qcom.rs` is compiled by `rusnux-drivers`, not this crate.

pub mod core;
mod ep0;
pub mod regs;
mod selftest;
mod trb;

pub use self::core::*;
use self::core::{ring_len, ring_pop, ring_push, EP_COUNT};
