// `seccomp` modes, operations, and flags (Linux AArch64 ABI).
pub(crate) const SECCOMP_MODE_DISABLED: u32 = 0;
pub(crate) const SECCOMP_MODE_STRICT: u32 = 1;
pub(crate) const SECCOMP_MODE_FILTER: u32 = 2;
pub(crate) const SECCOMP_SET_MODE_STRICT: u32 = 0;
pub(crate) const SECCOMP_SET_MODE_FILTER: u32 = 1;
pub(crate) const SECCOMP_GET_ACTION_AVAIL: u32 = 2;
pub(crate) const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1 << 0;
pub(crate) const SECCOMP_FILTER_FLAG_LOG: u32 = 1 << 1;
pub(crate) const SECCOMP_FILTER_FLAG_SPEC_ALLOW: u32 = 1 << 2;
