//! Task-binding runtime adapters for [`rusnux_fs::file`].

use super::file_table::FileRef;
use super::{KernelSyscallRuntime, FD_CLOEXEC, O_CLOEXEC};
use rusnux_linux_compat::errno::Errno;

pub(crate) type FdEntry = rusnux_fs::file::FdEntry<FileRef>;

const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;

pub(crate) fn fd_is_open(rt: &KernelSyscallRuntime, fd: i32) -> bool {
    fd >= 0
        && rt
            .files
            .lock()
            .fds
            .get(fd as usize)
            .is_some_and(Option::is_some)
}

pub(crate) fn sys_close_range(
    rt: &mut KernelSyscallRuntime,
    first: u32,
    last: u32,
    flags: u32,
) -> Result<usize, Errno> {
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 || first > last {
        return Err(Errno::EINVAL);
    }
    if flags & CLOSE_RANGE_UNSHARE != 0 {
        rt.unshare_files();
    }
    let cloexec_only = flags & CLOSE_RANGE_CLOEXEC != 0;
    let to_put = {
        let mut files = rt.files.lock();
        rusnux_fs::file::close_range(&mut files.fds, first, last, cloexec_only)
    };
    for file in to_put {
        rt.fput(file);
    }
    Ok(0)
}

pub(crate) fn sys_dup(rt: &mut KernelSyscallRuntime, oldfd: i32) -> Result<usize, Errno> {
    let file = rt.fget(oldfd)?;
    rt.fd_install(file, 0).map(|fd| fd as usize)
}

/// Unlike `dup3`, `dup2(fd, fd)` only checks that `fd` is open.
pub(crate) fn sys_dup2(
    rt: &mut KernelSyscallRuntime,
    oldfd: i32,
    newfd: i32,
) -> Result<usize, Errno> {
    if oldfd == newfd {
        return rt.fdget(oldfd).map(|_| oldfd as usize);
    }
    sys_dup3(rt, oldfd, newfd, 0)
}

pub(crate) fn sys_dup3(
    rt: &mut KernelSyscallRuntime,
    oldfd: i32,
    newfd: i32,
    flags: i32,
) -> Result<usize, Errno> {
    if (flags & !O_CLOEXEC) != 0 || oldfd == newfd {
        return Err(Errno::EINVAL);
    }
    if newfd < 0 || (newfd as usize) >= rt.files.lock().fds.len() {
        return Err(Errno::EBADF);
    }
    let file = rt.fget(oldfd)?;
    let fd_flags = if (flags & O_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let prev = {
        let mut files = rt.files.lock();
        let prev = files.fds[newfd as usize].take();
        files.fds[newfd as usize] = Some(FdEntry { file, fd_flags });
        prev
    };
    if let Some(prev) = prev {
        rt.fput(prev.file);
    }
    Ok(newfd as usize)
}

impl KernelSyscallRuntime {
    /// A cloned descriptor entry for `fd`.
    pub(crate) fn fdget(&self, fd: i32) -> Result<FdEntry, Errno> {
        self.files
            .lock()
            .fds
            .get(fd as usize)
            .and_then(Option::as_ref)
            .cloned()
            .ok_or(Errno::EBADF)
    }

    /// A new reference to the file behind `fd`, to be dropped with `fput`.
    pub(crate) fn fget(&self, fd: i32) -> Result<FileRef, Errno> {
        self.fdget(fd).map(|entry| entry.file)
    }

    /// Runs `op` on the file behind `fd`, holding a reference meanwhile.
    pub(crate) fn with_file<R>(
        &mut self,
        fd: i32,
        op: impl FnOnce(&mut Self, &FileRef) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        let file = self.fget(fd)?;
        let result = op(self, &file);
        self.fput(file);
        result
    }

    /// Gives `file` the lowest free descriptor. The reference is consumed, also
    /// when the table is full.
    pub(crate) fn fd_install(&mut self, file: FileRef, fd_flags: i32) -> Result<i32, Errno> {
        self.fd_install_from(0, file, fd_flags)
    }

    /// [`Self::fd_install`] at or above `min_fd`.
    pub(crate) fn fd_install_from(
        &mut self,
        min_fd: usize,
        file: FileRef,
        fd_flags: i32,
    ) -> Result<i32, Errno> {
        let error = {
            let mut files = self.files.lock();
            let free = files
                .fds
                .get(min_fd..)
                .filter(|tail| !tail.is_empty())
                .map(|tail| tail.iter().position(Option::is_none));
            match free {
                Some(Some(i)) => {
                    files.fds[min_fd + i] = Some(FdEntry { file, fd_flags });
                    return Ok((min_fd + i) as i32);
                }
                Some(None) => Errno::EMFILE,
                None => Errno::EINVAL,
            }
        };
        self.fput(file);
        Err(error)
    }

    /// Frees descriptor `fd` and drops its reference.
    pub(crate) fn close_fd(&mut self, fd: i32) -> Result<(), Errno> {
        let entry = self
            .files
            .lock()
            .fds
            .get_mut(fd as usize)
            .and_then(Option::take)
            .ok_or(Errno::EBADF)?;
        self.fput(entry.file);
        Ok(())
    }
}

use crate::uaccess;
use rusnux_fs::fcntl::Flock;
impl rusnux_fs::file::DescriptorHost for KernelSyscallRuntime {
    fn fdget(&self, fd: i32) -> Result<FdEntry, Errno> {
        self.fdget(fd)
    }
    fn fd_install_from(&mut self, min_fd: usize, file: FileRef, flags: i32) -> Result<i32, Errno> {
        self.fd_install_from(min_fd, file, flags)
    }
    fn set_cloexec(&mut self, fd: i32, on: bool) -> Result<(), Errno> {
        let mut files = self.files.lock();
        let entry = files
            .fds
            .get_mut(fd as usize)
            .and_then(Option::as_mut)
            .ok_or(Errno::EBADF)?;
        if on {
            entry.fd_flags |= FD_CLOEXEC;
        } else {
            entry.fd_flags &= !FD_CLOEXEC;
        }
        Ok(())
    }
    fn current_pid(&self) -> u64 {
        self.pid
    }
    fn check_ioctl(&mut self, fd: i32) -> Result<(), Errno> {
        self.mac_fd(fd, &["ioctl"])
    }
    fn with_file<R>(
        &mut self,
        fd: i32,
        op: impl FnOnce(&mut Self, &FileRef) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        self.with_file(fd, op)
    }
    fn read_int(addr: usize) -> Result<i32, Errno> {
        uaccess::read_user_val(addr)
    }
    fn write_int(addr: usize, val: i32) -> Result<(), Errno> {
        uaccess::write_user_val(addr, val)
    }
    fn read_flock(addr: usize) -> Result<Flock, Errno> {
        uaccess::read_user_val(addr)
    }
    fn write_flock(addr: usize, val: Flock) -> Result<(), Errno> {
        uaccess::write_user_val(addr, val)
    }
}
