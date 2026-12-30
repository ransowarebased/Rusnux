//! SELinux security server and userspace ABI. The kernel crate builds
//! hooks.rs against its VFS and task types.
mod avc;
#[path = "include/security.rs"]
mod security;
#[path = "../../tools/testing/selinux/selftest.rs"]
mod selftest;
mod selinuxfs;
mod ss;
mod status;

pub use security::*;
pub use selftest::{selftest_selinux, selftest_selinux_phase2};
pub use ss::header::*;
pub use ss::Decision;
pub use status::{SelinuxState, SelinuxStatus};
