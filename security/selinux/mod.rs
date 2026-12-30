//! SELinux security server, userspace ABI, and runtime hooks.
mod avc;
#[path = "include/classmap.rs"]
mod classmap;
pub mod hooks;
#[path = "include/objsec.rs"]
mod objsec;
#[path = "include/security.rs"]
mod security;
mod selinuxfs;
pub mod selinuxfs_vfs;
mod ss;
#[path = "ss/status.rs"]
mod status;

pub use avc::AvcAudit;
pub use classmap::{capability_perm, netlink_message_perm, socket_class};
pub use objsec::TaskSecurity;
pub use selinuxfs::{selinuxfs_is_transaction, selinuxfs_write_permission};

pub use security::*;
pub use ss::header::*;
pub use ss::Decision;
pub use status::{SelinuxState, SelinuxStatus};
