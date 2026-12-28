/// POSIX and Android task credentials, Linux capability masks, and SELinux SID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Creds {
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
    /// Bitmask of currently effective Linux capabilities.
    pub cap_effective: u64,
    /// Bitmask of permitted Linux capabilities.
    pub cap_permitted: u64,
    /// Bitmask of inheritable Linux capabilities across `execve`.
    pub cap_inheritable: u64,
    /// SELinux security identifier (SID) associated with the task.
    pub selinux_sid: u32,
}

impl Creds {
    /// Returns privileged root credentials with all effective/permitted capabilities set.
    pub const fn root() -> Self {
        Self {
            uid: 0,
            gid: 0,
            euid: 0,
            egid: 0,
            suid: 0,
            sgid: 0,
            cap_effective: u64::MAX,
            cap_permitted: u64::MAX,
            cap_inheritable: 0,
            selinux_sid: 1, // kernel / init SID placeholder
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
            cap_effective: 0,
            cap_permitted: 0,
            cap_inheritable: 0,
            selinux_sid: 0,
        }
    }
}

impl Default for Creds {
    fn default() -> Self {
        Self::root()
    }
}
