//! `open` and `fcntl` constants. ARM64 replaces some of them, see
//! [`crate::asm_arm64::fcntl`]; other architectures use them as they are.

/// Special `dirfd` sentinel indicating paths are resolved relative to the current directory.
pub const AT_FDCWD: i32 = -100;
pub const O_ACCMODE: i32 = 0o3;
pub const O_RDONLY: i32 = 0o0;
pub const O_WRONLY: i32 = 0o1;
pub const O_RDWR: i32 = 0o2;
pub const O_CREAT: i32 = 0o100;
pub const O_EXCL: i32 = 0o200;
pub const O_TRUNC: i32 = 0o1_000;
pub const O_APPEND: i32 = 0o2_000;
pub const O_NONBLOCK: i32 = 0o4_000;
pub const O_DSYNC: i32 = 0o10_000;
pub const O_DIRECT: i32 = 0o40_000;
pub const O_LARGEFILE: i32 = 0o100_000;
pub const O_DIRECTORY: i32 = 0o200_000;
pub const O_NOFOLLOW: i32 = 0o400_000;
pub const O_CLOEXEC: i32 = 0o2_000_000;
pub const O_PATH: i32 = 0o10_000_000;
pub const FD_CLOEXEC: i32 = 1;
pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
pub const AT_REMOVEDIR: i32 = 0x200;
pub const AT_EMPTY_PATH: i32 = 0x1000;
pub const RENAME_NOREPLACE: u32 = 1;
pub const UTIME_NOW: i64 = (1 << 30) - 1;
pub const UTIME_OMIT: i64 = (1 << 30) - 2;
pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const F_DUPFD_CLOEXEC: i32 = 1030;
