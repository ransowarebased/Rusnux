//! Bounded queue of deferred file-descriptor closes drained outside the Binder critical lock.

use super::defs::MAX_DEFERRED_CLOSES;
use super::error::BinderError;
use super::ring::RingBuf;

/// A single `(pid, fd)` pair queued for deferred closing outside the Binder lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredCloseEntry {
    /// Process ID owning [`Self::fd`].
    pub pid: i32,
    /// File descriptor number to close.
    pub fd: i32,
}

/// Fixed-capacity queue of `(pid, fd)` pairs awaiting deferred cleanup.
pub struct DeferredCloseQueue {
    queue: RingBuf<DeferredCloseEntry, MAX_DEFERRED_CLOSES>,
}

impl Default for DeferredCloseQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl DeferredCloseQueue {
    /// Creates an empty deferred-close queue.
    pub const fn new() -> Self {
        Self {
            queue: RingBuf::new(),
        }
    }

    /// Enqueues `(pid, fd)` for deferred closing, returning [`BinderError::FdLimit`] when full.
    pub fn enqueue(&mut self, pid: i32, fd: i32) -> Result<(), BinderError> {
        self.queue
            .push(DeferredCloseEntry { pid, fd })
            .map_err(|_| BinderError::FdLimit)
    }

    /// Dequeues the oldest pending `(pid, fd)` entry, if any.
    pub fn pop(&mut self) -> Option<DeferredCloseEntry> {
        self.queue.pop()
    }

    /// Drains all queued entries by invoking `f(pid, fd)` and returns the count closed.
    pub fn drain_with<F>(&mut self, mut f: F) -> usize
    where
        F: FnMut(i32, i32),
    {
        let mut drained = 0usize;
        while let Some(entry) = self.queue.pop() {
            f(entry.pid, entry.fd);
            drained += 1;
        }
        drained
    }

    /// Returns the number of queued entries.
    pub const fn len(&self) -> usize {
        self.queue.len()
    }

    /// Returns `true` if no deferred closes are pending.
    pub const fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Returns `true` if the queue has reached capacity.
    pub const fn is_full(&self) -> bool {
        self.queue.is_full()
    }

    /// Discards all pending entries.
    pub fn clear(&mut self) {
        self.queue.clear();
    }
}
