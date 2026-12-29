//! Clean-room AArch64 Linux / Android 11 / MIUI syscall ABI compatibility layer.
//!
//! This crate is `#![no_std]` and has zero external crate dependencies. It
//! defines standard AArch64 Linux (`asm-generic` / `arm64`) errno values,
//! syscall numbers, `#[repr(C)]` ABI structures, ioctl encoding/decoding
//! helpers, a trait-based syscall dispatcher with default `uname` and trace
//! hooks, and the structured `/dev`, `/proc`, and `/sys` contract registry
//! expected by Redmi Note 8 (`ginkgo`) MIUI `V12.5.2.0.RCOMIXM` userspace.

#![no_std]

#[path = "../../arch/arm64/kernel/syscall.rs"]
pub mod dispatch;
#[path = "../../include/linux/syscalls.rs"]
mod syscalls;
#[path = "../../include/uapi/asm-generic/errno.rs"]
pub mod errno;
#[path = "../../drivers/android/miui_contracts.rs"]
pub mod miui_contracts;
#[path = "../../arch/arm64/include/uapi/asm/unistd.rs"]
pub mod syscall_nr;
#[path = "../../include/uapi/linux/types.rs"]
pub mod types;

pub use dispatch::{
    dispatch_syscall, write_default_utsname, SyscallHandler, SyscallTraceEvent,
    DEFAULT_COMPAT_DOMAIN, DEFAULT_COMPAT_MACHINE, DEFAULT_COMPAT_NODENAME,
    DEFAULT_COMPAT_RELEASE, DEFAULT_COMPAT_SYSNAME, DEFAULT_COMPAT_VERSION,
};
pub use errno::Errno;
pub use syscall_nr::syscall_name;
pub use types::{
    ioc, ioc_dir, ioc_nr, ioc_size, ioc_type, ior, iow, iowr, AuxvType, CloneFlags, EpollEvent,
    FutexOp, IoVec, IoctlDir, KernelSigAction, LinuxDirent64, MmapFlags, MmapProt, Rlimit,
    SigAltStack, Stat, StatFs, Sysinfo, Timespec, Timeval, UtsName,
};
