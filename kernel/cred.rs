use alloc::vec::Vec;
use rusnux_security::selinux::{TaskSecurity, SECINITSID_KERNEL};

/// Task credentials, Linux capability masks, supplementary groups, and SELinux SID
/// (Linux `struct cred`).
///
/// Tasks hold `Arc<Cred>` and clone-on-write via `Arc::make_mut` when changing identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cred {
    /// Real user ID.
    pub uid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective user ID used for permission checks.
    pub euid: u32,
    /// Effective group ID used for permission checks.
    pub egid: u32,
    /// Saved set-user-ID.
    pub suid: u32,
    /// Saved set-group-ID.
    pub sgid: u32,
    /// Filesystem user ID.
    pub fsuid: u32,
    /// Filesystem group ID.
    pub fsgid: u32,
    /// Supplementary group IDs.
    pub groups: Vec<u32>,
    /// Bitmask of currently effective Linux capabilities.
    pub cap_effective: u64,
    /// Bitmask of permitted Linux capabilities.
    pub cap_permitted: u64,
    /// Bitmask of inheritable Linux capabilities across `execve`.
    pub cap_inheritable: u64,
    /// SELinux security identifiers associated with the task.
    pub security: TaskSecurity,
}

/// Compatibility alias for [`Cred`].
pub type Creds = Cred;

impl Cred {
    /// Returns privileged root credentials with all effective/permitted capabilities set.
    pub const fn root() -> Self {
        Self {
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            suid: 0,
            sgid: 0,
            fsuid: 0,
            fsgid: 0,
            groups: Vec::new(),
            cap_effective: u64::MAX,
            cap_permitted: u64::MAX,
            cap_inheritable: 0,
            security: TaskSecurity::new(SECINITSID_KERNEL),
        }
    }

    /// Returns unprivileged credentials for `(uid, gid)` with empty capability masks.
    pub const fn user(uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            euid: uid,
            egid: gid,
            suid: uid,
            sgid: gid,
            fsuid: uid,
            fsgid: gid,
            groups: Vec::new(),
            cap_effective: 0,
            cap_permitted: 0,
            cap_inheritable: 0,
            security: TaskSecurity::new(0),
        }
    }
}

impl Default for Cred {
    fn default() -> Self {
        Self::root()
    }
}

impl crate::runtime::KernelSyscallRuntime {
    /// Returns a mutable reference to this task's credentials, cloning first if shared.
    pub(crate) fn cred_mut(&mut self) -> &mut Cred {
        alloc::sync::Arc::make_mut(&mut self.cred)
    }
}
