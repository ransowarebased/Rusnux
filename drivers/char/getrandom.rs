use super::{uaccess, KernelSyscallRuntime};
pub use rusnux_char::random::*;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_getrandom(
    _rt: &mut KernelSyscallRuntime,
    buf: usize,
    buflen: usize,
    _flags: u32,
) -> Result<usize, Errno> {
    if buf == 0 && buflen > 0 {
        return Err(Errno::EFAULT);
    }
    if buflen == 0 {
        return Ok(0);
    }
    uaccess::validate_user_range(buf, buflen, true)?;
    let mut chunk = [0u8; 256];
    let mut total = 0usize;
    while total < buflen {
        let take = (buflen - total).min(chunk.len());
        fill_random(&mut chunk[..take]);
        uaccess::copy_to_user(buf + total, &chunk[..take])?;
        total += take;
    }
    Ok(buflen)
}
