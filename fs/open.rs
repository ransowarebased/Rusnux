use rusnux_uapi::fcntl::*;

// Open / descriptor flags (Linux AArch64 ABI).
const O_ACCMODE: i32 = 0o3;
const O_WRONLY: i32 = 0o1;
pub const O_CREAT: i32 = 0o100;
pub const O_EXCL: i32 = 0o200;
pub const O_TRUNC: i32 = 0o1_000;
// AArch64 values; other architectures put `O_DIRECT` and `O_LARGEFILE` here.
pub const O_DIRECTORY: i32 = 0o40_000;
pub const O_NOFOLLOW: i32 = 0o100_000;
pub const O_PATH: i32 = 0o10_000_000;

pub struct OpenFlags {
    pub fd_flags: i32,
    pub status_flags: i32,
    pub read: bool,
    pub write: bool,
    pub append: bool,
}
impl OpenFlags {
    pub fn parse(flags: i32) -> Self {
        let fd_flags = if (flags & O_CLOEXEC) != 0 {
            FD_CLOEXEC
        } else {
            0
        };
        let status_flags = flags & (O_NONBLOCK | O_APPEND);
        let accmode = flags & O_ACCMODE;
        let read = accmode != O_WRONLY;
        let write = accmode != O_RDONLY || (flags & O_TRUNC) != 0;
        let append = (flags & O_APPEND) != 0;

        Self {
            fd_flags,
            status_flags,
            read,
            write,
            append,
        }
    }
}
