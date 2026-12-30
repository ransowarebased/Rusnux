//! Filesystem sync syscalls (`sync`, `fsync`, `fdatasync`, `syncfs`).

use rusnux_uapi::errno::Errno;

/// Implements `sync(2)`.
pub fn sys_sync() -> Result<usize, Errno> {
    Ok(0)
}

/// Implements `fsync(2)` given whether `fd` refers to an open file.
pub fn sys_fsync(fd_open: bool) -> Result<usize, Errno> {
    if !fd_open {
        return Err(Errno::EBADF);
    }
    Ok(0)
}

/// Implements `fdatasync(2)` given whether `fd` refers to an open file.
pub fn sys_fdatasync(fd_open: bool) -> Result<usize, Errno> {
    sys_fsync(fd_open)
}

/// Implements `syncfs(2)` given whether `fd` refers to an open file.
pub fn sys_syncfs(fd_open: bool) -> Result<usize, Errno> {
    sys_fsync(fd_open)
}
