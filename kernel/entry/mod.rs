//! Syscall entry policy and userspace trap dispatch.

use crate::seccomp;
use crate::KernelSyscallRuntime;
use rusnux_uapi::linux::seccomp::{SECCOMP_MODE_DISABLED, SECCOMP_MODE_STRICT};

#[path = "syscall-common.rs"]
pub(crate) mod syscall_common;
pub(crate) mod user;

pub use syscall_common::SyscallEntry;
pub(crate) use syscall_common::syscall_count;
