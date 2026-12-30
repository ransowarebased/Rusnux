use super::file::FdKind;
use super::{
    uaccess, ByteRing, KernelSyscallRuntime, FD_CLOEXEC, MAX_PIPES, O_CLOEXEC, O_NONBLOCK,
    PIPE_BUF_CAP,
};
use crate::global::Global;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_linux_compat::errno::Errno;

/// Global kernel pipe table. Always drop the guard before waking waiters.
pub(crate) static PIPES: Global<PipeTable> = Global::new(PipeTable::new);

struct PipeEntry {
    ring: ByteRing,
    readers: usize,
    writers: usize,
    queued: usize,
}

/// Bounded in-kernel pipe table backing `SYS_PIPE2`.
pub struct PipeTable {
    slots: Vec<Option<PipeEntry>>,
}

impl Default for PipeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PipeTable {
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
    fn close_reader_inner(&mut self, id: usize) -> bool {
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

    /// Drops one reader reference and reclaims the slot when both counts reach zero.
    pub fn close_reader(&mut self, id: usize) {
        if self.close_reader_inner(id) {
            let _ = crate::task::wake_pipe_waiters(id, true);
        }
    }

    /// Drops one writer reference and reclaims the slot when both counts reach zero.
    /// Returns `true` if readers should be woken after dropping any table lock.
    fn close_writer_inner(&mut self, id: usize) -> bool {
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

    /// Drops one writer reference and reclaims the slot when both counts reach zero.
    pub fn close_writer(&mut self, id: usize) {
        if self.close_writer_inner(id) {
            let _ = crate::task::wake_pipe_waiters(id, false);
        }
    }

    fn read_inner(&mut self, id: usize, out: &mut [u8]) -> Result<usize, Errno> {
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

    /// Reads buffered bytes from pipe `id`, returning `Ok(0)` on EOF or `EAGAIN` if empty with active writers.
    pub fn read(&mut self, id: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let n = self.read_inner(id, out)?;
        if n > 0 {
            let _ = crate::task::wake_pipe_waiters(id, true);
        }
        Ok(n)
    }

    fn write_inner(&mut self, id: usize, data: &[u8]) -> Result<usize, Errno> {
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

    /// Writes bytes into pipe `id`, returning `EPIPE` with no readers or `EAGAIN` when full.
    pub fn write(&mut self, id: usize, data: &[u8]) -> Result<usize, Errno> {
        let n = self.write_inner(id, data)?;
        if n > 0 {
            let _ = crate::task::wake_pipe_waiters(id, false);
        }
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

/// Drops a read end on [`PIPES`] and wakes writers after releasing the lock.
pub(crate) fn pipe_close_reader(id: usize) {
    let wake = PIPES.lock().close_reader_inner(id);
    if wake {
        let _ = crate::task::wake_pipe_waiters(id, true);
    }
}

/// Drops a write end on [`PIPES`] and wakes readers after releasing the lock.
pub(crate) fn pipe_close_writer(id: usize) {
    let wake = PIPES.lock().close_writer_inner(id);
    if wake {
        let _ = crate::task::wake_pipe_waiters(id, false);
    }
}

/// Reads from pipe `id` on [`PIPES`] and wakes writers after releasing the lock.
pub(crate) fn pipe_read(id: usize, out: &mut [u8]) -> Result<usize, Errno> {
    let n = PIPES.lock().read_inner(id, out)?;
    if n > 0 {
        let _ = crate::task::wake_pipe_waiters(id, true);
    }
    Ok(n)
}

/// Writes to pipe `id` on [`PIPES`] and wakes readers after releasing the lock.
pub(crate) fn pipe_write(id: usize, data: &[u8]) -> Result<usize, Errno> {
    let n = PIPES.lock().write_inner(id, data)?;
    if n > 0 {
        let _ = crate::task::wake_pipe_waiters(id, false);
    }
    Ok(n)
}

pub(super) fn sys_pipe2(
    rt: &mut KernelSyscallRuntime,
    pipefd: usize,
    flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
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
    let pipe_id = PIPES.lock().create()?;
    let rfd = match rt.alloc_fd_from(0, FdKind::PipeRead { id: pipe_id }, fd_flags, status_flags) {
        Ok(fd) => fd,
        Err(e) => {
            pipe_close_reader(pipe_id);
            pipe_close_writer(pipe_id);
            return Err(e);
        }
    };
    let wfd = match rt.alloc_fd_from(0, FdKind::PipeWrite { id: pipe_id }, fd_flags, status_flags) {
        Ok(fd) => fd,
        Err(e) => {
            rt.files.lock().fds[rfd as usize] = None;
            pipe_close_reader(pipe_id);
            pipe_close_writer(pipe_id);
            return Err(e);
        }
    };
    uaccess::write_user_val(pipefd, [rfd, wfd])?;
    Ok(0)
}
