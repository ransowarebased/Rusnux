#![no_std]

//! Core `no_std` kernel services for `rusnux`.
//!
//! Provides physical/virtual memory management, coalescing heap allocator,
//! multi-sink ring-buffered logging, read-only FDT/DTB parser, task &
//! round-robin scheduler primitives, VFS (`devfs`, `procfs`, `sysfs`),
//! ELF64 AArch64 loader/parser, console registry, and boot self-tests.

extern crate alloc;

#[path = "../../include/linux/console.rs"]
pub mod console;
#[path = "../../kernel/cred.rs"]
mod cred;
#[path = "../../fs/binfmt_elf.rs"]
pub mod elf;
#[path = "../../drivers/of/fdt.rs"]
pub mod fdt;
#[path = "../../kernel/printk/printk.rs"]
pub mod log;
pub use rusnux_mm as mm;
#[path = "../../drivers/char/random.rs"]
pub mod rng;
#[path = "task.rs"]
pub mod runtime;
#[path = "../../tools/testing/selftests/kernel.rs"]
pub mod selftest;
#[path = "../../kernel/sched/core.rs"]
pub mod task;
#[path = "../../fs/vfs.rs"]
pub mod vfs;

pub use rusnux_arch_aarch64 as arch;
pub use rusnux_linux_compat as compat;
