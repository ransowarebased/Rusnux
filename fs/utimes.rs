//! `utimensat(2)` (Linux `fs/utimes.c`).

use crate::internal::Current;
use crate::namei::resolve_at;
use crate::namespace::vfs_to_errno;
use rusnux_arch::abi::fcntl::{UTIME_NOW, UTIME_OMIT};
use rusnux_arch::timer;
use rusnux_linux::uaccess;
use rusnux_security::selinux::hooks::MacHooks;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Timespec;

pub fn parse_time(t: Timespec, now: (u64, u64)) -> Result<Option<(u64, u64)>, Errno> {
    if t.tv_nsec == UTIME_OMIT {
        Ok(None)
    } else if t.tv_nsec == UTIME_NOW {
        Ok(Some(now))
    } else {
        let secs = u64::try_from(t.tv_sec).map_err(|_| Errno::EINVAL)?;
        let nsecs = u64::try_from(t.tv_nsec).map_err(|_| Errno::EINVAL)?;
        if nsecs >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }
        Ok(Some((secs, nsecs)))
    }
}

/// `utimensat(2)`.
pub fn sys_utimensat<C: Current>(
    rt: &mut C,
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
        resolve_at(rt, dirfd, pathname)?
    };
    let now_ns = timer::uptime_ns();
    let now = (now_ns / 1_000_000_000, now_ns % 1_000_000_000);
    let (atime, mtime) = if times == 0 {
        (Some(now), Some(now))
    } else {
        let ts: [Timespec; 2] = uaccess::read_user_val(times)?;
        let parse_one = |t| parse_time(t, now);
        (parse_one(ts[0])?, parse_one(ts[1])?)
    };
    if pathname == 0 {
        rt.mac_fd(dirfd, &["setattr"])?;
    } else {
        rt.mac_path(&path, true, &["setattr"])?;
    }
    let vfs = rt.vfs().ok_or(Errno::EROFS)?;
    vfs.utimes(&path, atime, mtime).map_err(vfs_to_errno)?;
    Ok(0)
}
