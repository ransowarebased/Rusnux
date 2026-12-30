//! Task-binding runtime adapters for [`rusnux_fs::pipe`].

use super::file_table::{alloc_file, File};
use super::read_write::{read_to_user, write_from_user};
use super::{
    signal, task, uaccess, KernelSyscallRuntime, FD_CLOEXEC, MAX_PIPES, O_CLOEXEC, O_NONBLOCK,
    PIPE_BUF_CAP, POLLERR, POLLHUP,
};
use crate::fs::{FileOperations, POLLIN, POLLOUT};
use crate::global::Global;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;

/// Global kernel pipe table. Always drop the guard before waking waiters.
pub(crate) static PIPES: Global<PipeTable> = Global::new(PipeTable::new);

pub type PipeTable = rusnux_fs::pipe::PipeTable<MAX_PIPES, PIPE_BUF_CAP>;

pub(crate) fn sys_pipe2(
    rt: &mut KernelSyscallRuntime,
    pipefd: usize,
    flags: i32,
) -> Result<usize, Errno> {
    if pipefd == 0 {
        return Err(Errno::EFAULT);
    }
    if (flags & !(O_CLOEXEC | O_NONBLOCK)) != 0 {
        return Err(Errno::EINVAL);
    }
    uaccess::validate_user_range(pipefd, size_of::<[i32; 2]>(), true)?;
    let fd_flags = if (flags & O_CLOEXEC) != 0 {
        FD_CLOEXEC
    } else {
        0
    };
    let status_flags = flags & O_NONBLOCK;
    let id = crate::pipe::PIPES.lock().create()?;
    let reader = alloc_file(PipeReader(id), None, status_flags);
    let writer = alloc_file(PipeWriter(id), None, status_flags);
    let rfd = match rt.fd_install(reader, fd_flags) {
        Ok(fd) => fd,
        Err(e) => {
            rt.fput(writer);
            return Err(e);
        }
    };
    let wfd = match rt.fd_install(writer, fd_flags) {
        Ok(fd) => fd,
        Err(e) => {
            rt.close_fd(rfd)?;
            return Err(e);
        }
    };
    uaccess::write_user_val(pipefd, [rfd, wfd])?;
    Ok(0)
}

/// Read end of pipe `0`.
struct PipeReader(usize);
/// Write end of pipe `0`.
struct PipeWriter(usize);

impl KernelSyscallRuntime {
    fn wake_pipe(&mut self, id: usize, write: bool) {
        let _ = crate::task::SCHEDULER.lock().wake_matching(
            |t| matches!(t.wait_reason, task::WaitReason::Pipe { id: wid, write: ww } if wid == id && ww == write),
        );
    }

    /// Block on pipe `id` and return the error that restarts the syscall.
    fn pipe_wait(&mut self, file: &File, id: usize, write: bool) -> Errno {
        let nonblock = (file.flags() & O_NONBLOCK) != 0;
        // SVC defers the EL0 unwind while holding the runtime lock. A runnable
        // peer can still fill or drain this pipe while the caller sleeps.
        if nonblock || (!self.unwind_on_exit && !task::has_other_runnable_task(self.tid)) {
            return Errno::EAGAIN;
        }
        if signal::has_unmasked_pending(self) {
            return Errno::EINTR;
        }
        let reason = task::WaitReason::Pipe { id, write };
        let _ = crate::task::SCHEDULER
            .lock()
            .block_task_with(self.tid, reason, None);
        task::request_block(task::WaitRequest {
            reason,
            deadline_ns: None,
        });
        Errno::EAGAIN
    }

    fn pipe_read(&mut self, id: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let n = crate::pipe::PIPES.lock().read(id, out)?;
        if n > 0 {
            let _ = task::wake_pipe_waiters(id, true);
            self.wake_pipe(id, true);
        }
        Ok(n)
    }

    fn pipe_write(&mut self, id: usize, data: &[u8]) -> Result<usize, Errno> {
        let n = crate::pipe::PIPES.lock().write(id, data)?;
        if n > 0 {
            let _ = task::wake_pipe_waiters(id, false);
            self.wake_pipe(id, false);
        }
        Ok(n)
    }
}

fn pipe_stat(id: usize, stat: &mut Stat) {
    stat.st_ino = 2000 + id as u64;
    stat.st_mode = 0o010_600; // S_IFIFO | 0600
}

impl FileOperations<KernelSyscallRuntime> for PipeReader {
    fn read(
        &self,
        file: &File,
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        match read_to_user(buf, count, false, |chunk| rt.pipe_read(self.0, chunk)) {
            Err(Errno::EAGAIN) => Err(rt.pipe_wait(file, self.0, false)),
            result => result,
        }
    }

    fn read_iter(
        &self,
        _file: &File,
        rt: &mut KernelSyscallRuntime,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        rt.pipe_read(self.0, out)
    }

    fn wait_readable(&self, file: &File, rt: &mut KernelSyscallRuntime) -> Errno {
        rt.pipe_wait(file, self.0, false)
    }

    fn pread(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _pos: u64,
        _out: &mut [u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn pwrite(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _pos: u64,
        _data: &[u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn llseek(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _offset: isize,
        _whence: i32,
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn poll(&self, _file: &File, _rt: &mut KernelSyscallRuntime, requested: i16) -> i16 {
        let mut events = 0;
        if (requested & POLLIN) != 0 && crate::pipe::PIPES.lock().readable(self.0) {
            events |= POLLIN;
        }
        if crate::pipe::PIPES.lock().has_eof(self.0) {
            events |= POLLHUP;
        }
        events
    }

    fn bytes_available(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
    ) -> Result<usize, Errno> {
        Ok(crate::pipe::PIPES.lock().bytes_available(self.0))
    }

    fn getattr(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        pipe_stat(self.0, stat);
        Ok(())
    }

    fn release(
        &self,
        _file: &File,
        rt: &mut KernelSyscallRuntime,
        _put: &mut Vec<super::file_table::FileRef>,
    ) {
        if crate::pipe::PIPES.lock().close_reader(self.0) {
            let _ = task::wake_pipe_waiters(self.0, true);
        }
        rt.wake_pipe(self.0, true);
    }
}

impl FileOperations<KernelSyscallRuntime> for PipeWriter {
    fn write(
        &self,
        file: &File,
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        match write_from_user(buf, count, |chunk| rt.pipe_write(self.0, chunk)) {
            Err(Errno::EAGAIN) => Err(rt.pipe_wait(file, self.0, true)),
            result => result,
        }
    }

    fn write_iter(
        &self,
        _file: &File,
        rt: &mut KernelSyscallRuntime,
        data: &[u8],
    ) -> Result<usize, Errno> {
        rt.pipe_write(self.0, data)
    }

    fn pread(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _pos: u64,
        _out: &mut [u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn pwrite(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _pos: u64,
        _data: &[u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn llseek(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _offset: isize,
        _whence: i32,
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn poll(&self, _file: &File, _rt: &mut KernelSyscallRuntime, requested: i16) -> i16 {
        let mut events = 0;
        if (requested & POLLOUT) != 0 && crate::pipe::PIPES.lock().writable(self.0) {
            events |= POLLOUT;
        }
        if crate::pipe::PIPES.lock().is_broken(self.0) {
            events |= POLLERR;
        }
        events
    }

    fn getattr(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        pipe_stat(self.0, stat);
        Ok(())
    }

    fn release(
        &self,
        _file: &File,
        rt: &mut KernelSyscallRuntime,
        _put: &mut Vec<super::file_table::FileRef>,
    ) {
        if crate::pipe::PIPES.lock().close_writer(self.0) {
            let _ = task::wake_pipe_waiters(self.0, false);
        }
        rt.wake_pipe(self.0, false);
    }
}
