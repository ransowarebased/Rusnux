//! AArch64 MMU and translation-table modules (`arch/arm64/mm`).
//!
//! Separate from the `rusnux-arm64-mm` crate (`lib.rs`).

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod fault;
pub mod mmu;
pub mod pgd;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod proc;
