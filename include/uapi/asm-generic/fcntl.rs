/// Special `dirfd` sentinel indicating paths are resolved relative to the current directory.
pub const AT_FDCWD: i32 = -100;
pub(crate) const O_RDONLY: i32 = 0o0;
pub(crate) const O_APPEND: i32 = 0o2_000;
pub(crate) const O_CLOEXEC: i32 = 0o2_000_000;
pub(crate) const O_NONBLOCK: i32 = 0o4_000;
pub(crate) const FD_CLOEXEC: i32 = 1;
pub(crate) const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
pub(crate) const F_GETFD: i32 = 1;
pub(crate) const F_SETFD: i32 = 2;
pub(crate) const F_GETFL: i32 = 3;
pub(crate) const F_SETFL: i32 = 4;
pub(crate) const F_DUPFD_CLOEXEC: i32 = 1030;
// `newfstatat` / `faccessat2` flags (Linux AArch64 ABI).
pub(crate) const AT_EMPTY_PATH: i32 = 0x1000;
