//! Clean-room `#![no_std]` security subsystem for `rusnux`.
//!
//! Provides zero-dependency, zero-`unsafe` implementations of:
//! - A bounded classic BPF `seccomp` virtual machine ([`seccomp`]) matching
//!   the AArch64 `seccomp_data` and `sock_filter` ABIs.
//! - SELinux binary policy loading and access decisions ([`selinux`]).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod seccomp;
pub mod selinux;

pub use seccomp::{
    eval_program, seccomp_action_rank, seccomp_ret_action, seccomp_ret_data, seccomp_ret_errno,
    selftest_seccomp, validate_program, SeccompData, SeccompError, SeccompFilterStack, SockFilter,
    AUDIT_ARCH_AARCH64, BPF_ABS, BPF_ADD, BPF_ALU, BPF_AND, BPF_B, BPF_DIV, BPF_H, BPF_IMM, BPF_JA,
    BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JSET, BPF_K, BPF_LD, BPF_LDX, BPF_LEN, BPF_LSH,
    BPF_MAXINSNS, BPF_MEM, BPF_MEMWORDS, BPF_MISC, BPF_MOD, BPF_MUL, BPF_NEG, BPF_OR, BPF_RET,
    BPF_RSH, BPF_ST, BPF_STX, BPF_SUB, BPF_TAX, BPF_TXA, BPF_W, BPF_X, BPF_XOR,
    SECCOMP_DATA_LEN, SECCOMP_RET_ACTION, SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW,
    SECCOMP_RET_DATA, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL, SECCOMP_RET_KILL_PROCESS,
    SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRACE, SECCOMP_RET_TRAP,
    SECCOMP_RET_USER_NOTIF,
};

pub use selinux::{
    parse_policydb_summary, selftest_selinux, selftest_selinux_phase2, selinuxfs_is_transaction,
    selinuxfs_write_permission, capability_perm, netlink_message_perm, socket_class,
    AvcAudit, HandleUnknown, TaskSecurity,
    PolicydbSummary, SelinuxError, SelinuxMode, SelinuxPolicyInfo, SelinuxState, SelinuxStatus,
    DEFAULT_POLICYVERS, POLICYDB_CONFIG_MLS, POLICYDB_CONFIG_UNKNOWN_ALLOW,
    POLICYDB_CONFIG_UNKNOWN_DENY, POLICYDB_CONFIG_UNKNOWN_MASK, POLICYDB_CONFIG_UNKNOWN_REJECT,
    POLICYDB_EXT_HEADER_LEN, POLICYDB_MIN_HEADER_LEN, POLICYDB_VERSION_MAX, POLICYDB_VERSION_MIN,
    SELINUX_MAX_CONTEXT_LEN, SELINUX_POLICYDB_MAGIC, SELINUX_POLICYDB_STRING, SELINUX_STATUS_LEN,
    SELINUX_STATUS_VERSION,
};
