/// Special `dirfd` sentinel indicating paths are resolved relative to the current directory.
pub const AT_FDCWD: i32 = -100;
pub const O_RDONLY: i32 = 0o0;
pub const O_APPEND: i32 = 0o2_000;
pub const O_CLOEXEC: i32 = 0o2_000_000;
pub const O_NONBLOCK: i32 = 0o4_000;
pub const FD_CLOEXEC: i32 = 1;
pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_DUPFD_CLOEXEC: i32 = 1030;
// `newfstatat` / `faccessat2` flags (Linux AArch64 ABI).
pub const AT_EMPTY_PATH: i32 = 0x1000;
