//! `getcwd(2)` (Linux `fs/d_path.c`).

use crate::internal::Current;
use rusnux_linux::uaccess;
use rusnux_uapi::errno::Errno;

/// Implements `getcwd(2)`.
pub fn sys_getcwd<C: Current>(rt: &mut C, buf: usize, size: usize) -> Result<usize, Errno> {
    let cwd = rt.fs().lock().cwd.clone();
    let n = cwd.len();
    if size <= n {
        return Err(Errno::ERANGE);
    }
    uaccess::copy_to_user(buf, cwd.as_bytes())?;
    uaccess::copy_to_user(buf + n, &[0])?;
    Ok(n + 1)
}
