#![no_std]
//! Clean-room Linux syscall ABI compatibility layer.
//!
//! A single import point for the errno values, ABI structures, the selected
//! architecture's syscall numbers ([`syscall_nr`]) and the trait-based
//! dispatcher ([`dispatch`]).

pub mod dispatch;
pub use rusnux_arch::abi::syscall_nr;
pub use rusnux_uapi::{errno, types};

pub use dispatch::{
    dispatch_syscall, write_default_utsname, SyscallHandler, SyscallTraceEvent,
    DEFAULT_COMPAT_DOMAIN, DEFAULT_COMPAT_MACHINE, DEFAULT_COMPAT_NODENAME, DEFAULT_COMPAT_RELEASE,
    DEFAULT_COMPAT_SYSNAME, DEFAULT_COMPAT_VERSION,
};
pub use errno::Errno;
pub use syscall_nr::syscall_name;
pub use types::{
    ioc, ioc_dir, ioc_nr, ioc_size, ioc_type, ior, iow, iowr, AuxvType, CloneFlags, EpollEvent,
    FutexOp, IoVec, IoctlDir, KernelSigAction, LinuxDirent64, MmapFlags, MmapProt, Rlimit,
    SigAltStack, Stat, StatFs, Sysinfo, Timespec, Timeval, UtsName,
};
