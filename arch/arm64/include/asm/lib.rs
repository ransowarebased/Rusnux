#![no_std]
//! Low-level AArch64 accessors (Linux `arch/arm64/include/asm`).
//!
//! The lowest architecture layer: it depends on no other Rusnux crate.
//! `uaccess.rs` in this directory is built by the kernel crate, which owns the
//! syscall runtime it extends.

pub mod arch_timer;
pub mod barrier;
pub mod cacheflush;
pub mod cputype;
pub mod io;
pub mod irqflags;
/// Processor topology limits (Linux `asm/smp.h`).
pub mod smp {
    /// Maximum number of logical CPUs tracked across all clusters.
    pub const MAX_CPUS: usize = 8;
}
pub mod sysreg;
pub mod tlbflush;
