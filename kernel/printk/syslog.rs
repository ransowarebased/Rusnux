use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;
pub use rusnux_printk::*;

pub(super) fn sys_syslog(
    _rt: &mut KernelSyscallRuntime,
    ty: i32,
    _bufp: usize,
    _len: i32,
) -> Result<usize, Errno> {
    if ty == 10 {
        return Ok(LOG_RING_SIZE);
    }
    Ok(0)
}
