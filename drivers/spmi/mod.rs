//! SPMI bus abstraction and Qualcomm PMIC arbiter driver.

#[allow(clippy::module_inception)]
mod spmi;
pub mod spmi_pmic_arb;

pub use spmi::SpmiBus;
