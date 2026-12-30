//! `fadvise64(2)` syscall implementation.

use rusnux_uapi::errno::Errno;

/// Implements `fadvise64(2)` given whether `fd` refers to an open file.
pub fn sys_fadvise64(
    fd_open: bool,
    _offset: isize,
    _len: isize,
    _advice: i32,
) -> Result<usize, Errno> {
    if !fd_open {
        return Err(Errno::EBADF);
    }
    Ok(0)
}
