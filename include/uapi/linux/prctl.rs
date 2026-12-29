pub(crate) const PR_SET_NAME: i32 = 15;
pub(crate) const PR_GET_NAME: i32 = 16;
pub(crate) const PR_GET_SECCOMP: i32 = 21;
pub(crate) const PR_SET_NO_NEW_PRIVS: i32 = 38;
pub(crate) const PR_GET_NO_NEW_PRIVS: i32 = 39;
/// Android Bionic VMA naming extension (`PR_SET_VMA`).
pub(crate) const PR_SET_VMA: i32 = 0x5356_4d41;
