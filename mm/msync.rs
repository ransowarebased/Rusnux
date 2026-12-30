//! `msync(2)` syscall implementation.

use super::PAGE_SIZE;
use rusnux_uapi::errno::Errno;

/// Implements `msync(2)`.
pub fn sys_msync(addr: usize, _length: usize, _flags: i32) -> Result<usize, Errno> {
    if (addr as u64 & (PAGE_SIZE - 1)) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}
