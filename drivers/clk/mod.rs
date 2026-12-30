//! Clock and reset controller interfaces and vendor clock drivers.

#[allow(clippy::module_inception)]
mod clk;
pub mod qcom;

pub use clk::{ClockController, ClockDesc, ClockTableProfile, ResetController, ResetDesc};
