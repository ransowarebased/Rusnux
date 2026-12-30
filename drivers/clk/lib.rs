#![no_std]
//! Clock and reset controllers.

use rusnux_linux::bus::BusError;

#[path = "mod.rs"]
pub mod clk;
#[path = "qcom/gcc_sm6125.rs"]
pub mod gcc_sm6125;
