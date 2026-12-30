//! Current working directory syscall (`getcwd(2)`).

use rusnux_uapi::errno::Errno;

/// Implements `getcwd(2)` given the caller's cwd string and a `copy_to_user` sink.
pub fn sys_getcwd(
    cwd: &str,
    buf: usize,
    size: usize,
    copy_to_user: impl Fn(usize, &[u8]) -> Result<(), Errno>,
) -> Result<usize, Errno> {
    let n = cwd.len();
    if size <= n {
        return Err(Errno::ERANGE);
    }
    copy_to_user(buf, cwd.as_bytes())?;
    copy_to_user(buf + n, &[0])?;
    Ok(n + 1)
}
