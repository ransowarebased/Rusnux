//! `madvise(2)` syscall implementation.

use rusnux_uapi::errno::Errno;

/// Implements `madvise(2)`.
pub fn sys_madvise(_addr: usize, _len: usize, _advice: i32) -> Result<usize, Errno> {
    Ok(0)
}
