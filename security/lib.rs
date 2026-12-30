//! Clean-room `#![no_std]` security subsystem for `rusnux`.
//!
//! Zero-dependency, zero-`unsafe` SELinux binary policy loading and access
//! decisions ([`selinux`]).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod selinux;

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
