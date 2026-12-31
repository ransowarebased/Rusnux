//! Clock and reset controller interfaces and vendor clock drivers.

mod clk_core;
pub mod qcom;

pub use clk_core::{ClockController, ClockDesc, ClockTableProfile, ResetController, ResetDesc};
