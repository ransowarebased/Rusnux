//! Task-binding runtime adapters for [`rusnux_fs::utimes`].

use super::namespace::vfs_to_errno;
use super::{uaccess, KernelSyscallRuntime};
use rusnux_arch::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

pub(crate) fn sys_utimensat(
    rt: &mut KernelSyscallRuntime,
    dirfd: i32,
    pathname: usize,
    times: usize,
    flags: i32,
) -> Result<usize, Errno> {
    let path = if pathname == 0 {
        match rt.fdget(dirfd)?.file.vfs_path() {
            Some(path) => path.into(),
            None => return Ok(0),
        }
    } else {
        let _ = flags;
        rt.resolve_at(dirfd, pathname)?
    };
    let now_ns = timer::uptime_ns();
    let now = (now_ns / 1_000_000_000, now_ns % 1_000_000_000);
    let (atime, mtime) = if times == 0 {
        (Some(now), Some(now))
    } else {
        let ts: [Timespec; 2] = uaccess::read_user_val(times)?;
        let parse_one = |t| rusnux_fs::utimes::parse_time(t, now);
        (parse_one(ts[0])?, parse_one(ts[1])?)
    };
    if pathname == 0 {
        rt.mac_fd(dirfd, &["setattr"])?;
    } else {
        rt.mac_path(&path, true, &["setattr"])?;
    }
    let vfs = rt.vfs.as_ref().ok_or(Errno::EROFS)?;
    vfs.utimes(&path, atime, mtime).map_err(vfs_to_errno)?;
    Ok(0)
}
