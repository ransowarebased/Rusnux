#![no_std]
//! Power supply class drivers.

use rusnux_drv_spmi::spmi::SpmiBus;
use rusnux_linux::bus::BusError;

#[path = "supply/power_supply.rs"]
pub mod power_supply;
