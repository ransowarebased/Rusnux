//! Runtime adapters binding reusable subsystem crates to `KernelSyscallRuntime`.

pub(crate) mod bpf_syscall;
pub(crate) mod cgroupfs;
pub(crate) mod memory;
pub(crate) mod mm;
pub(crate) mod net;
pub(crate) mod reset_keys;
pub(crate) mod selinux;
pub(crate) mod uaccess;
