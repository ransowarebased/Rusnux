//! USB PHY drivers used by [`crate::dwc3`].
//!
//! Kept isolated from the generic Synopsys controller core so non-Qualcomm
//! boards (e.g. Samsung Exynos) simply plug in their own PHY module or pass
//! `qusb2_phy: None`.

pub mod qusb2;

pub use qusb2::{init_qusb2_phy, Qusb2PhyProfile, SM6125_QUSB2_INIT_SEQ};
