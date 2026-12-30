//! Anonymous pipes (Linux `fs/pipe.c`).

use crate::internal::Current;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch::abi::fcntl::{FD_CLOEXEC, O_CLOEXEC, O_NONBLOCK};
use rusnux_lib::global::Global;
use rusnux_lib::kfifo::ByteRing;
use rusnux_linux::file::alloc_file;
use rusnux_linux::fs::{File, FileOperations, POLLIN, POLLOUT};
use rusnux_linux::sched::{WaitReason, WaitRequest};
use rusnux_linux::uaccess;
use rusnux_linux::uio::{read_to_user, write_from_user};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::poll::{POLLERR, POLLHUP};
use rusnux_uapi::types::Stat;

/// Maximum number of concurrent pipes.
pub const MAX_PIPES: usize = 32;
/// Ring buffer capacity in bytes for each pipe.
pub const PIPE_BUF_CAP: usize = 65536;

/// Global kernel pipe table. Always drop the guard before waking waiters.
pub static PIPES: Global<PipeTable<MAX_PIPES, PIPE_BUF_CAP>> = Global::new(PipeTable::new);

struct PipeEntry {
    ring: ByteRing,
    readers: usize,
    writers: usize,
    queued: usize,
}

/// Bounded in-kernel pipe table backing `SYS_PIPE2`.
pub struct PipeTable<const MAX_PIPES: usize, const PIPE_BUF_CAP: usize> {
    slots: Vec<Option<PipeEntry>>,
}

impl<const MAX_PIPES: usize, const PIPE_BUF_CAP: usize> Default
    for PipeTable<MAX_PIPES, PIPE_BUF_CAP>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_PIPES: usize, const PIPE_BUF_CAP: usize> PipeTable<MAX_PIPES, PIPE_BUF_CAP> {
    /// Allocates an empty pipe table with capacity for `MAX_PIPES` concurrent pipes.
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_PIPES);
        for _ in 0..MAX_PIPES {
            slots.push(None);
        }
        Self { slots }
    }

    /// Creates a new pipe with one reader and one writer reference and returns its slot ID.
    pub fn create(&mut self) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(PipeEntry {
                    ring: ByteRing::new(PIPE_BUF_CAP),
                    readers: 1,
                    writers: 1,
                    queued: 0,
                });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    /// Increments the reader reference count for pipe `id`.
    pub fn inc_reader(&mut self, id: usize) {
        if let Some(Some(p)) = self.slots.get_mut(id) {
            p.readers = p.readers.saturating_add(1);
        }
    }

    /// Increments the writer reference count for pipe `id`.
    pub fn inc_writer(&mut self, id: usize) {
        if let Some(Some(p)) = self.slots.get_mut(id) {
            p.writers = p.writers.saturating_add(1);
        }
    }

    /// Drops one reader reference and reclaims the slot when both counts reach zero.
    /// Returns `true` if writers should be woken after dropping any table lock.
    pub fn close_reader(&mut self, id: usize) -> bool {
        let mut wake_writers = false;
        let drop_slot = if let Some(Some(p)) = self.slots.get_mut(id) {
            p.readers = p.readers.saturating_sub(1);
            wake_writers = p.readers == 0;
            p.readers == 0 && p.writers == 0
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
        }
        wake_writers
    }

    /// Drops one writer reference and reclaims the slot when both counts reach zero.
    /// Returns `true` if readers should be woken after dropping any table lock.
    pub fn close_writer(&mut self, id: usize) -> bool {
        let mut wake_readers = false;
        let drop_slot = if let Some(Some(p)) = self.slots.get_mut(id) {
            p.writers = p.writers.saturating_sub(1);
            wake_readers = p.writers == 0;
            p.readers == 0 && p.writers == 0
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
        }
        wake_readers
    }

    pub fn read(&mut self, id: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let Some(Some(p)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        if out.is_empty() {
            return Ok(0);
        }
        if p.ring.is_empty() {
            return if p.writers == 0 {
                Ok(0) // EOF
            } else {
                Err(Errno::EAGAIN)
            };
        }
        let n = p.ring.read(out);
        p.queued = p.queued.saturating_sub(n);
        Ok(n)
    }

    pub fn write(&mut self, id: usize, data: &[u8]) -> Result<usize, Errno> {
        let Some(Some(p)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        if data.is_empty() {
            return Ok(0);
        }
        if p.readers == 0 {
            return Err(Errno::EPIPE);
        }
        if p.ring.is_full() {
            return Err(Errno::EAGAIN);
        }
        let n = p.ring.write(data);
        p.queued = p.queued.saturating_add(n);
        Ok(n)
    }

    /// Returns the number of unread bytes currently buffered in pipe `id` (for `FIONREAD`).
    pub fn bytes_available(&self, id: usize) -> usize {
        match self.slots.get(id) {
            Some(Some(p)) => p.queued,
            _ => 0,
        }
    }

    /// Returns the number of free bytes available for writing in pipe `id`.
    pub fn bytes_free(&self, id: usize) -> usize {
        match self.slots.get(id) {
            Some(Some(p)) => p.ring.cap().saturating_sub(p.queued),
            _ => 0,
        }
    }

    /// Returns the number of open read-end descriptors for pipe `id`.
    pub fn reader_count(&self, id: usize) -> usize {
        match self.slots.get(id) {
            Some(Some(p)) => p.readers,
            _ => 0,
        }
    }

    /// Returns the number of open write-end descriptors for pipe `id`.
    pub fn writer_count(&self, id: usize) -> usize {
        match self.slots.get(id) {
            Some(Some(p)) => p.writers,
            _ => 0,
        }
    }

    /// Returns `true` if all write ends of pipe `id` have been closed (`POLLHUP` on read end).
    pub fn has_eof(&self, id: usize) -> bool {
        matches!(self.slots.get(id), Some(Some(p)) if p.writers == 0)
    }

    /// Returns `true` if all read ends of pipe `id` have been closed (`POLLERR` on write end).
    pub fn is_broken(&self, id: usize) -> bool {
        matches!(self.slots.get(id), Some(Some(p)) if p.readers == 0)
    }

    /// Returns `true` if pipe `id` has unread data or has reached EOF (zero writers).
    pub fn readable(&self, id: usize) -> bool {
        matches!(self.slots.get(id), Some(Some(p)) if !p.ring.is_empty() || p.writers == 0)
    }

    /// Returns `true` if pipe `id` has free buffer space or would fail with `EPIPE`.
    pub fn writable(&self, id: usize) -> bool {
        matches!(self.slots.get(id), Some(Some(p)) if !p.ring.is_full() || p.readers == 0)
    }
}

/// `pipe2(2)`.
pub fn sys_pipe2<C: Current>(rt: &mut C, pipefd: usize, flags: i32) -> Result<usize, Errno> {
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
    let id = PIPES.lock().create()?;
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

fn wake_pipe<C: Current>(rt: &C, id: usize, write: bool) {
    rt.wake_up(WaitReason::Pipe { id, write }, true);
}

/// Block until `reason` is woken and return the error that restarts the syscall.
pub(crate) fn wait_event<C: Current>(rt: &mut C, file: &File<C>, reason: WaitReason) -> Errno {
    let nonblock = (file.flags() & O_NONBLOCK) != 0;
    // SVC defers the EL0 unwind while holding the runtime lock. A runnable
    // peer can still make progress while the caller sleeps.
    if nonblock || (!rt.may_block() && !rt.other_task_runnable()) {
        return Errno::EAGAIN;
    }
    if rt.signal_pending() {
        return Errno::EINTR;
    }
    rt.block_now(reason);
    rt.request_block(WaitRequest {
        reason,
        deadline_ns: None,
    });
    Errno::EAGAIN
}

fn pipe_read<C: Current>(rt: &mut C, id: usize, out: &mut [u8]) -> Result<usize, Errno> {
    let n = PIPES.lock().read(id, out)?;
    if n > 0 {
        wake_pipe(rt, id, true);
    }
    Ok(n)
}

fn pipe_write<C: Current>(rt: &mut C, id: usize, data: &[u8]) -> Result<usize, Errno> {
    let n = PIPES.lock().write(id, data)?;
    if n > 0 {
        wake_pipe(rt, id, false);
    }
    Ok(n)
}

fn pipe_stat(id: usize, stat: &mut Stat) {
    stat.st_ino = 2000 + id as u64;
    stat.st_mode = 0o010_600; // S_IFIFO | 0600
}

impl<C: Current> FileOperations<C> for PipeReader {
    fn read(&self, file: &File<C>, rt: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        match read_to_user(buf, count, false, |chunk| pipe_read(rt, self.0, chunk)) {
            Err(Errno::EAGAIN) => Err(wait_event(
                rt,
                file,
                WaitReason::Pipe {
                    id: self.0,
                    write: false,
                },
            )),
            result => result,
        }
    }

    fn read_iter(&self, _file: &File<C>, rt: &mut C, out: &mut [u8]) -> Result<usize, Errno> {
        pipe_read(rt, self.0, out)
    }

    fn wait_readable(&self, file: &File<C>, rt: &mut C) -> Errno {
        wait_event(
            rt,
            file,
            WaitReason::Pipe {
                id: self.0,
                write: false,
            },
        )
    }

    fn pread(
        &self,
        _file: &File<C>,
        _rt: &mut C,
        _pos: u64,
        _out: &mut [u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn pwrite(
        &self,
        _file: &File<C>,
        _rt: &mut C,
        _pos: u64,
        _data: &[u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn llseek(
        &self,
        _file: &File<C>,
        _rt: &mut C,
        _offset: isize,
        _whence: i32,
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn poll(&self, _file: &File<C>, _rt: &mut C, requested: i16) -> i16 {
        let mut events = 0;
        if (requested & POLLIN) != 0 && PIPES.lock().readable(self.0) {
            events |= POLLIN;
        }
        if PIPES.lock().has_eof(self.0) {
            events |= POLLHUP;
        }
        events
    }

    fn bytes_available(&self, _file: &File<C>, _rt: &mut C) -> Result<usize, Errno> {
        Ok(PIPES.lock().bytes_available(self.0))
    }

    fn getattr(
        &self,
        _file: &File<C>,
        _rt: &mut C,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        pipe_stat(self.0, stat);
        Ok(())
    }

    fn release(&self, _file: &File<C>, rt: &mut C, _put: &mut Vec<Arc<File<C>>>) {
        let userspace = PIPES.lock().close_reader(self.0);
        rt.wake_up(
            WaitReason::Pipe {
                id: self.0,
                write: true,
            },
            userspace,
        );
    }
}

impl<C: Current> FileOperations<C> for PipeWriter {
    fn write(&self, file: &File<C>, rt: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        match write_from_user(buf, count, |chunk| pipe_write(rt, self.0, chunk)) {
            Err(Errno::EAGAIN) => Err(wait_event(
                rt,
                file,
                WaitReason::Pipe {
                    id: self.0,
                    write: true,
                },
            )),
            result => result,
        }
    }

    fn write_iter(&self, _file: &File<C>, rt: &mut C, data: &[u8]) -> Result<usize, Errno> {
        pipe_write(rt, self.0, data)
    }

    fn pread(
        &self,
        _file: &File<C>,
        _rt: &mut C,
        _pos: u64,
        _out: &mut [u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn pwrite(
        &self,
        _file: &File<C>,
        _rt: &mut C,
        _pos: u64,
        _data: &[u8],
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn llseek(
        &self,
        _file: &File<C>,
        _rt: &mut C,
        _offset: isize,
        _whence: i32,
    ) -> Result<usize, Errno> {
        Err(Errno::ESPIPE)
    }

    fn poll(&self, _file: &File<C>, _rt: &mut C, requested: i16) -> i16 {
        let mut events = 0;
        if (requested & POLLOUT) != 0 && PIPES.lock().writable(self.0) {
            events |= POLLOUT;
        }
        if PIPES.lock().is_broken(self.0) {
            events |= POLLERR;
        }
        events
    }

    fn getattr(
        &self,
        _file: &File<C>,
        _rt: &mut C,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        pipe_stat(self.0, stat);
        Ok(())
    }

    fn release(&self, _file: &File<C>, rt: &mut C, _put: &mut Vec<Arc<File<C>>>) {
        let userspace = PIPES.lock().close_writer(self.0);
        rt.wake_up(
            WaitReason::Pipe {
                id: self.0,
                write: false,
            },
            userspace,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn drain_before_eof_and_reuse_closed_slot() {
        let mut table = PipeTable::<1, 8>::new();
        let id = table.create().unwrap();
        let mut out = [0; 3];
        assert_eq!(table.read(id, &mut out), Err(Errno::EAGAIN));
        assert_eq!(table.write(id, b"abc"), Ok(3));
        assert!(table.close_writer(id));
        assert_eq!(table.read(id, &mut out), Ok(3));
        assert_eq!(&out, b"abc");
        assert_eq!(table.read(id, &mut out), Ok(0));
        assert!(table.close_reader(id));
        assert_eq!(table.create(), Ok(id));
        assert!(table.close_reader(id));
        assert_eq!(table.write(id, b"x"), Err(Errno::EPIPE));
    }
}
