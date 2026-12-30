#![no_std]
//! Qualcomm MSM DRM display takeover drivers (`drivers/gpu/drm/msm`):
//! - `dsi`: MIPI DSI host command path
//! - `mdss_sde`: SDE/DPU continuous-splash scanout

#[cfg(test)]
extern crate std;

pub use rusnux_lib::regio;

#[path = "dsi/dsi_host.rs"]
pub mod dsi;
#[path = "sde/sde_kms.rs"]
pub mod mdss_sde;
