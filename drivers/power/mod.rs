//! Power management, reset, and power-supply drivers.

mod reset;
pub mod supply;

pub use reset::msm_poweroff;
