//! I/O scheduling priority syscalls (`ioprio_set`, `ioprio_get`).

use rusnux_uapi::errno::Errno;

/// Implements `ioprio_set(2)`.
pub fn sys_ioprio_set(_which: i32, _who: i32, _ioprio: i32) -> Result<usize, Errno> {
    Ok(0)
}

/// Implements `ioprio_get(2)`.
pub fn sys_ioprio_get(_which: i32, _who: i32) -> Result<usize, Errno> {
    Ok(0)
}
