//! SPMI bus abstraction and Qualcomm PMIC arbiter driver.

#[allow(clippy::module_inception)]
mod spmi;
#[path = "spmi-pmic-arb.rs"]
pub mod spmi_pmic_arb;

pub use spmi::SpmiBus;
