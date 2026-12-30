//! Kernel `syslog(2)` control operations.

/// Handles `syslog(2)` control commands (currently `SYSLOG_ACTION_SIZE_BUFFER`).
pub fn syslog(ty: i32, _bufp: usize, _len: i32) -> usize {
    if ty == 10 {
        return crate::LOG_RING_SIZE;
    }
    0
}
