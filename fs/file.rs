//! The descriptor table, as in Linux `fs/file.c`: numbers naming open files,
//! each with its own close-on-exec flag.

use crate::internal::Current;
use alloc::vec::Vec;
use rusnux_arch::abi::fcntl::{FD_CLOEXEC, O_CLOEXEC};
use rusnux_linux::fdtable::{FdEntry, FdTable};
use rusnux_uapi::errno::Errno;

const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;

pub fn close_range<F>(
    fds: &mut [Option<FdEntry<F>>],
    first: u32,
    last: u32,
    cloexec_only: bool,
) -> Vec<F> {
    let mut to_put = Vec::new();
    for (fd, slot) in fds.iter_mut().enumerate().skip(first as usize) {
        if fd > last as usize {
            break;
        }
        if cloexec_only {
            if let Some(entry) = slot {
                entry.fd_flags |= FD_CLOEXEC;
            }
        } else if let Some(entry) = slot.take() {
            to_put.push(entry.file);
        }
    }
    to_put
}

/// Closes the descriptors marked close-on-exec (Linux `do_close_on_exec`).
pub fn do_close_on_exec<C: FdTable>(rt: &mut C) {
    let mut to_put = Vec::new();
    {
        let mut files = rt.files().lock();
        for slot in files.fds.iter_mut() {
            if slot
                .as_ref()
                .is_some_and(|fd| fd.fd_flags & FD_CLOEXEC != 0)
            {
                if let Some(entry) = slot.take() {
                    to_put.push(entry.file);
                }
            }
        }
    }
    for file in to_put {
        rt.fput(file);
    }
}

/// `close_range(2)`.
pub fn sys_close_range<C: Current>(
    rt: &mut C,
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
        let mut files = rt.files().lock();
        close_range(&mut files.fds, first, last, cloexec_only)
    };
    for file in to_put {
        rt.fput(file);
    }
    Ok(0)
}

/// `dup(2)`.
pub fn sys_dup<C: Current>(rt: &mut C, oldfd: i32) -> Result<usize, Errno> {
    let file = rt.fget(oldfd)?;
    rt.fd_install(file, 0).map(|fd| fd as usize)
}

/// Unlike `dup3`, `dup2(fd, fd)` only checks that `fd` is open.
pub fn sys_dup2<C: Current>(rt: &mut C, oldfd: i32, newfd: i32) -> Result<usize, Errno> {
    if oldfd == newfd {
        return rt.fdget(oldfd).map(|_| oldfd as usize);
    }
    sys_dup3(rt, oldfd, newfd, 0)
}

/// `dup3(2)`.
pub fn sys_dup3<C: Current>(
    rt: &mut C,
    oldfd: i32,
    newfd: i32,
    flags: i32,
) -> Result<usize, Errno> {
    if (flags & !O_CLOEXEC) != 0 || oldfd == newfd {
        return Err(Errno::EINVAL);
    }
    if newfd < 0 || (newfd as usize) >= rt.files().lock().fds.len() {
        return Err(Errno::EBADF);
    }
    let file = rt.fget(oldfd)?;
    let fd_flags = if (flags & O_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let prev = {
        let mut files = rt.files().lock();
        let prev = files.fds[newfd as usize].take();
        files.fds[newfd as usize] = Some(FdEntry { file, fd_flags });
        prev
    };
    if let Some(prev) = prev {
        rt.fput(prev.file);
    }
    Ok(newfd as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn close_range_marks_then_detaches_only_selected_files() {
        let entry = |file| Some(FdEntry { file, fd_flags: 0 });
        let mut fds = [entry(1), None, entry(3), entry(4)];
        assert!(close_range(&mut fds, 1, 2, true).is_empty());
        assert_eq!(fds[2].as_ref().unwrap().fd_flags, FD_CLOEXEC);
        assert_eq!(fds[3].as_ref().unwrap().fd_flags, 0);
        assert_eq!(close_range(&mut fds, 1, u32::MAX, false), [3, 4]);
        assert!(fds[0].is_some());
        assert!(fds[1..].iter().all(Option::is_none));
    }
}
