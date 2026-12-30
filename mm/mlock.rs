//! Memory locking syscalls (`mlock`, `munlock`, `mlockall`, `munlockall`).

use rusnux_uapi::errno::Errno;

/// Implements `mlock(2)`.
pub fn sys_mlock(_addr: usize, _len: usize) -> Result<usize, Errno> {
    Ok(0)
}

/// Implements `munlock(2)`.
pub fn sys_munlock(_addr: usize, _len: usize) -> Result<usize, Errno> {
    Ok(0)
}

/// Implements `mlockall(2)`.
pub fn sys_mlockall(_flags: i32) -> Result<usize, Errno> {
    Ok(0)
}

/// Implements `munlockall(2)`.
pub fn sys_munlockall() -> Result<usize, Errno> {
    Ok(0)
}
