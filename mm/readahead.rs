//! `readahead(2)` syscall implementation.

use rusnux_uapi::errno::Errno;

/// Implements `readahead(2)` given whether `fd` refers to an open file.
pub fn sys_readahead(fd_open: bool, _offset: isize, _count: usize) -> Result<usize, Errno> {
    super::fadvise::sys_fadvise64(fd_open, 0, 0, 0)
}
