//! The descriptor table (`include/linux/fdtable.h`): numbers naming open files,
//! each with its own close-on-exec flag.

use crate::file;
use crate::fs::{File, FileContext};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::abi::fcntl::FD_CLOEXEC;
use rusnux_locking::IrqSafeSpinLock;
use rusnux_uapi::errno::Errno;

/// One open descriptor.
#[derive(Clone)]
pub struct FdEntry<F> {
    /// The open file.
    pub file: F,
    /// Descriptor flags (`FD_CLOEXEC`).
    pub fd_flags: i32,
}

/// Open file descriptor table (Linux `struct files_struct`), shared on `CLONE_FILES`.
pub struct FilesStruct<C: FileContext> {
    /// Slots indexed by descriptor number.
    pub fds: Vec<Option<FdEntry<Arc<File<C>>>>>,
}

/// Descriptor operations of the calling task.
pub trait FdTable: FileContext {
    /// The task's descriptor table.
    fn files(&self) -> &Arc<IrqSafeSpinLock<FilesStruct<Self>>>;

    /// A cloned descriptor entry for `fd`.
    fn fdget(&self, fd: i32) -> Result<FdEntry<Arc<File<Self>>>, Errno> {
        let idx = usize::try_from(fd).map_err(|_| Errno::EBADF)?;
        self.files()
            .lock()
            .fds
            .get(idx)
            .and_then(Option::as_ref)
            .cloned()
            .ok_or(Errno::EBADF)
    }

    /// Whether `fd` names an open file.
    fn fd_is_open(&self, fd: i32) -> bool {
        usize::try_from(fd).is_ok_and(|idx| {
            self.files()
                .lock()
                .fds
                .get(idx)
                .is_some_and(Option::is_some)
        })
    }

    /// A new reference to the file behind `fd`, to be dropped with `fput`.
    fn fget(&self, fd: i32) -> Result<Arc<File<Self>>, Errno> {
        self.fdget(fd).map(|entry| entry.file)
    }

    /// Drops a reference; the last one releases the file.
    fn fput(&mut self, file: Arc<File<Self>>) {
        file::fput(self, file);
    }

    /// Runs `op` on the file behind `fd`, holding a reference meanwhile.
    fn with_file<R>(
        &mut self,
        fd: i32,
        op: impl FnOnce(&mut Self, &Arc<File<Self>>) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        let file = self.fget(fd)?;
        let result = op(self, &file);
        self.fput(file);
        result
    }

    /// Gives `file` the lowest free descriptor. The reference is consumed, also
    /// when the table is full.
    fn fd_install(&mut self, file: Arc<File<Self>>, fd_flags: i32) -> Result<i32, Errno> {
        self.fd_install_from(0, file, fd_flags)
    }

    /// [`Self::fd_install`] at or above `min_fd`.
    fn fd_install_from(
        &mut self,
        min_fd: usize,
        file: Arc<File<Self>>,
        fd_flags: i32,
    ) -> Result<i32, Errno> {
        let error = {
            let mut files = self.files().lock();
            let free = files
                .fds
                .get(min_fd..)
                .filter(|tail| !tail.is_empty())
                .map(|tail| tail.iter().position(Option::is_none));
            match free {
                Some(Some(i)) => {
                    let fd = min_fd + i;
                    if let Ok(fd_i32) = i32::try_from(fd) {
                        files.fds[fd] = Some(FdEntry { file, fd_flags });
                        return Ok(fd_i32);
                    }
                    Errno::EMFILE
                }
                Some(None) => Errno::EMFILE,
                None => Errno::EINVAL,
            }
        };
        self.fput(file);
        Err(error)
    }

    /// Frees descriptor `fd` and drops its reference.
    fn close_fd(&mut self, fd: i32) -> Result<(), Errno> {
        let idx = usize::try_from(fd).map_err(|_| Errno::EBADF)?;
        let entry = self
            .files()
            .lock()
            .fds
            .get_mut(idx)
            .and_then(Option::take)
            .ok_or(Errno::EBADF)?;
        self.fput(entry.file);
        Ok(())
    }

    /// Sets or clears the close-on-exec flag of `fd`.
    fn set_cloexec(&mut self, fd: i32, on: bool) -> Result<(), Errno> {
        let idx = usize::try_from(fd).map_err(|_| Errno::EBADF)?;
        let mut files = self.files().lock();
        let entry = files
            .fds
            .get_mut(idx)
            .and_then(Option::as_mut)
            .ok_or(Errno::EBADF)?;
        if on {
            entry.fd_flags |= FD_CLOEXEC;
        } else {
            entry.fd_flags &= !FD_CLOEXEC;
        }
        Ok(())
    }
}
