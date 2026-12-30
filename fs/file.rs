//! The descriptor table, as in Linux `fs/file.c`: numbers naming open files,
//! each with its own close-on-exec flag.

shared_operations! {
    use alloc::vec::Vec;
    use rusnux_uapi::fcntl::FD_CLOEXEC;
    #[derive(Clone)]
    pub struct FdEntry<F> {
        pub file: F,
        pub fd_flags: i32,
    }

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

    use crate::fcntl::Flock;
    use alloc::sync::Arc;
    use rusnux_linux::fs::{File, FileContext};
    use rusnux_uapi::errno::Errno;
    /// Descriptor operations used by fcntl and ioctl.
    pub trait DescriptorHost: FileContext {
        fn fdget(&self, fd: i32) -> Result<FdEntry<Arc<File<Self>>>, Errno>;
        fn fd_install_from(
            &mut self,
            min_fd: usize,
            file: Arc<File<Self>>,
            flags: i32,
        ) -> Result<i32, Errno>;
        fn set_cloexec(&mut self, fd: i32, on: bool) -> Result<(), Errno>;
        fn current_pid(&self) -> u64;
        fn check_ioctl(&mut self, fd: i32) -> Result<(), Errno>;
        fn with_file<R>(
            &mut self,
            fd: i32,
            op: impl FnOnce(&mut Self, &Arc<File<Self>>) -> Result<R, Errno>,
        ) -> Result<R, Errno>;
        fn read_int(addr: usize) -> Result<i32, Errno>;
        fn write_int(addr: usize, val: i32) -> Result<(), Errno>;
        fn read_flock(addr: usize) -> Result<Flock, Errno>;
        fn write_flock(addr: usize, val: Flock) -> Result<(), Errno>;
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
}

task_operations! {
    use super::file_table::FileRef;
    use super::{KernelSyscallRuntime, FD_CLOEXEC, O_CLOEXEC};
    use rusnux_linux_compat::errno::Errno;

    pub(super) type FdEntry = rusnux_fs::file::FdEntry<FileRef>;

    pub(crate) fn fd_is_open(rt: &KernelSyscallRuntime, fd: i32) -> bool {
        fd >= 0
            && rt
                .files
                .lock()
                .fds
                .get(fd as usize)
                .is_some_and(Option::is_some)
    }

    pub(super) fn sys_close_range(
        rt: &mut KernelSyscallRuntime,
        first: u32,
        last: u32,
        flags: u32,
    ) -> Result<usize, Errno> {
        if first > last {
            return Err(Errno::EINVAL);
        }
        let cloexec_only = (flags & 4) != 0; // CLOSE_RANGE_CLOEXEC
        let to_put = {
            let mut files = rt.files.lock();
            rusnux_fs::file::close_range(&mut files.fds, first, last, cloexec_only)
        };
        for file in to_put {
            rt.fput(file);
        }
        Ok(0)
    }

    pub(super) fn sys_dup(rt: &mut KernelSyscallRuntime, oldfd: i32) -> Result<usize, Errno> {
        let file = rt.fget(oldfd)?;
        rt.fd_install(file, 0).map(|fd| fd as usize)
    }

    pub(super) fn sys_dup3(
        rt: &mut KernelSyscallRuntime,
        oldfd: i32,
        newfd: i32,
        flags: i32,
    ) -> Result<usize, Errno> {
        if oldfd < 0 || newfd < 0 || (newfd as usize) >= rt.files.lock().fds.len() {
            return Err(Errno::EBADF);
        }
        if oldfd == newfd || (flags & !O_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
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
        pub(super) fn fdget(&self, fd: i32) -> Result<FdEntry, Errno> {
            self.files
                .lock()
                .fds
                .get(fd as usize)
                .and_then(Option::as_ref)
                .cloned()
                .ok_or(Errno::EBADF)
        }

        /// A new reference to the file behind `fd`, to be dropped with `fput`.
        pub(super) fn fget(&self, fd: i32) -> Result<FileRef, Errno> {
            self.fdget(fd).map(|entry| entry.file)
        }

        /// Runs `op` on the file behind `fd`, holding a reference meanwhile.
        pub(super) fn with_file<R>(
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
        pub(super) fn fd_install(&mut self, file: FileRef, fd_flags: i32) -> Result<i32, Errno> {
            self.fd_install_from(0, file, fd_flags)
        }

        /// [`Self::fd_install`] at or above `min_fd`.
        pub(super) fn fd_install_from(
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
        pub(super) fn close_fd(&mut self, fd: i32) -> Result<(), Errno> {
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
}
