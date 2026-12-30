//! Syscall trace buffer and tracing runtime hooks.

use crate::KernelSyscallRuntime;

mod trace_syscalls;

pub use trace_syscalls::{
    SyscallTraceEntry, SyscallTraceSummary, MAX_SYSCALL_TRACE, SYSCALL_TRACE_HEAD,
    SYSCALL_TRACE_TAIL,
};
#[cfg(feature = "selftests")]
pub(crate) use trace_syscalls::TRACE;
