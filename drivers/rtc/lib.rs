#![no_std]
//! Real-time clocks.

use rusnux_drv_spmi::spmi::SpmiBus;
use rusnux_linux::bus::BusError;

pub mod rtc;
