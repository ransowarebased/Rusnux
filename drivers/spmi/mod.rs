//! SPMI bus abstraction and Qualcomm PMIC arbiter driver.

mod spmi_core;
pub mod spmi_pmic_arb;

pub use spmi_core::SpmiBus;
