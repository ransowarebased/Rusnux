use super::file::{FdEntry, FdKind};
use super::namespace::vfs_to_errno;
use super::{uaccess, KernelSyscallRuntime};
use rusnux_arch_aarch64::timer;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timespec;

const UTIME_NOW: i64 = (1 << 30) - 1;
const UTIME_OMIT: i64 = (1 << 30) - 2;

pub(super) fn sys_utimensat(
    rt: &mut KernelSyscallRuntime,
    dirfd: i32,
    pathname: usize,
    times: usize,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let path = if pathname == 0 {
        match rt.files.lock().fds.get(dirfd as usize).and_then(Option::as_ref) {
            Some(FdEntry {
                kind: FdKind::VfsFile { path, .. },
                ..
            }) => path.clone(),
            Some(_) => return Ok(0),
            None => return Err(Errno::EBADF),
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
        let parse_one = |t: Timespec| -> Result<Option<(u64, u64)>, Errno> {
            if t.tv_nsec == UTIME_OMIT {
                Ok(None)
            } else if t.tv_nsec == UTIME_NOW {
                Ok(Some(now))
            } else if t.tv_sec < 0 || t.tv_nsec < 0 || t.tv_nsec >= 1_000_000_000 {
                Err(Errno::EINVAL)
            } else {
                Ok(Some((t.tv_sec as u64, t.tv_nsec as u64)))
            }
        };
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
