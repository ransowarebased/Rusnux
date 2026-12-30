//! SELinux security server and userspace ABI. The kernel crate builds
//! hooks.rs and selinuxfs_vfs.rs against its VFS and task types.
mod avc;
#[path = "include/classmap.rs"]
mod classmap;
#[path = "include/objsec.rs"]
mod objsec;
#[path = "include/security.rs"]
mod security;
#[path = "../../tools/testing/selftests/selinux/selftest.rs"]
mod selftest;
mod selinuxfs;
mod ss;
#[path = "ss/status.rs"]
mod status;

pub use avc::AvcAudit;
pub use classmap::{capability_perm, netlink_message_perm, socket_class};
pub use objsec::TaskSecurity;
pub use selinuxfs::{selinuxfs_is_transaction, selinuxfs_write_permission};

pub use security::*;
pub use selftest::{selftest_selinux, selftest_selinux_phase2};
pub use ss::header::*;
pub use ss::Decision;
pub use status::{SelinuxState, SelinuxStatus};
