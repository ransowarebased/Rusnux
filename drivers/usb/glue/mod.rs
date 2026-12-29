//! SoC-specific wrapper glue modules for `snps,dwc3` controllers.
//!
//! Generic Synopsys DWC3 logic lives in [`crate::dwc3`]; vendor-specific
//! register banks (e.g. Qualcomm `QSCRATCH`, future Samsung Exynos/Apple) stay
//! isolated here behind optional profile hooks.

pub mod qcom_qscratch;

pub use qcom_qscratch::{QscratchOps, QscratchProfile, SM6125_QSCRATCH_OPS};
