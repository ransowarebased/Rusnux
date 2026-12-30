//! File locking syscalls (`flock`).

use rusnux_uapi::errno::Errno;

// `flock` operations.
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

/// Implements `flock(2)` given whether `fd` refers to an open file.
pub fn sys_flock(fd_open: bool, operation: i32) -> Result<usize, Errno> {
    if !fd_open {
        return Err(Errno::EBADF);
    }
    let op = operation & !LOCK_NB;
    if !matches!(op, LOCK_SH | LOCK_EX | LOCK_UN) {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}
