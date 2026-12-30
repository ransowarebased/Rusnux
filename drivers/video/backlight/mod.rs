//! Backlight core and vendor drivers (`drivers/video/backlight`).

#[allow(clippy::module_inception)]
mod backlight;
pub mod qcom_wled;

pub use self::backlight::*;
