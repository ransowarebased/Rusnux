shared_operations! {
    use rusnux_uapi::errno::Errno;
    use rusnux_uapi::types::Timespec;

    const UTIME_NOW: i64 = (1 << 30) - 1;
    const UTIME_OMIT: i64 = (1 << 30) - 2;

    pub fn parse_time(t: Timespec, now: (u64, u64)) -> Result<Option<(u64, u64)>, Errno> {
        if t.tv_nsec == UTIME_OMIT {
            Ok(None)
        } else if t.tv_nsec == UTIME_NOW {
            Ok(Some(now))
        } else if t.tv_sec < 0 || t.tv_nsec < 0 || t.tv_nsec >= 1_000_000_000 {
            Err(Errno::EINVAL)
        } else {
            Ok(Some((t.tv_sec as u64, t.tv_nsec as u64)))
        }
    }
}

task_operations! {
    use super::namespace::vfs_to_errno;
    use super::{uaccess, KernelSyscallRuntime};
    use rusnux_arch::timer;
    use rusnux_linux_compat::errno::Errno;
    use rusnux_linux_compat::types::Timespec;

    pub(super) fn sys_utimensat(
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
}
