#![no_std]
//! I2C bus controller drivers.

use rusnux_linux::bus::{BusError, I2cBus};

#[path = "busses/qcom_geni_i2c.rs"]
pub mod qcom_geni_i2c;
