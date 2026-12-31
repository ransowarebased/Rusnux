//! Low-level AArch64 HAL header modules (`arch/arm64/include/asm`).
//!
//! Separate from the `rusnux-asm` crate (`lib.rs`), which has no dependency on
//! `rusnux-arch-aarch64`.

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod mmu_context;
pub mod pgalloc;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod processor;
pub mod sections;
