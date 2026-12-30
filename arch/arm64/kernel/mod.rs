//! AArch64 kernel HAL modules (`arch/arm64/kernel`).
//!
//! Separate from the `rusnux-arm-smccc` crate (`smccc-call.rs`).

pub mod entry;
pub mod head;
pub mod irq;
pub mod psci;
pub mod smp;
pub mod usermode;
