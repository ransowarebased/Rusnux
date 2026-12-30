use rusnux_arch::abi::fcntl::*;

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
