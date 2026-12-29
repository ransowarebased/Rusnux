//! Allocation descriptor metadata for Binder arena transaction buffers.

use super::error::BinderError;

/// Metadata describing an active buffer allocated inside a process's `mmap` arena.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allocation {
    /// Byte offset from the start of the process's `mmap` arena.
    pub offset: usize,
    /// Total allocated size in bytes (aligned to `BINDER_ALLOC_ALIGN`).
    pub size: usize,
    /// Size of the embedded object-offsets region in bytes.
    pub offsets_size: usize,
    /// Extra bytes reserved for scatter-gather payload buffers.
    pub buffers_size: usize,
    /// Process ID that originated the transaction owning this buffer.
    pub sender_pid: i32,
    /// Userspace pointer corresponding to `arena_base + offset`.
    pub user_ptr: u64,
    /// When `true`, callers should zero the buffer contents before returning memory.
    pub clear_on_free: bool,
    /// Tracks whether this handle should be freed when released.
    pub free_on_drop: bool,
}

impl Allocation {
    /// Constructs an [`Allocation`] descriptor.
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        offset: usize,
        size: usize,
        offsets_size: usize,
        buffers_size: usize,
        sender_pid: i32,
        user_ptr: u64,
        clear_on_free: bool,
        free_on_drop: bool,
    ) -> Self {
        Self {
            offset,
            size,
            offsets_size,
            buffers_size,
            sender_pid,
            user_ptr,
            clear_on_free,
            free_on_drop,
        }
    }

    /// Returns the exclusive end byte offset (`offset + size`).
    pub const fn end_offset(&self) -> usize {
        self.offset.saturating_add(self.size)
    }

    /// Returns the primary payload bytes available before `offsets_size` and `buffers_size`.
    pub const fn data_size(&self) -> usize {
        self.size
            .saturating_sub(self.offsets_size)
            .saturating_sub(self.buffers_size)
    }

    /// Returns the starting byte offset of the object-offsets table within the arena.
    pub const fn offsets_start(&self) -> usize {
        self.offset.saturating_add(self.data_size())
    }

    /// Returns `true` if `[offset, offset + size)` fits within an arena of `arena_len` bytes.
    pub const fn is_within(&self, arena_len: usize) -> bool {
        match self.offset.checked_add(self.size) {
            Some(end) => end <= arena_len,
            None => false,
        }
    }

    /// Returns `(start, end)` byte indices within the arena slice.
    pub const fn slice_range(&self) -> (usize, usize) {
        (self.offset, self.end_offset())
    }

    /// Returns a zero-copy immutable view into `arena`, validating bounds.
    pub fn slice<'a>(&self, arena: &'a [u8]) -> Result<&'a [u8], BinderError> {
        let end = self
            .offset
            .checked_add(self.size)
            .ok_or(BinderError::BufferOutOfBounds)?;
        if end > arena.len() {
            return Err(BinderError::BufferOutOfBounds);
        }
        Ok(&arena[self.offset..end])
    }

    /// Returns a zero-copy mutable view into `arena`, validating bounds.
    pub fn slice_mut<'a>(&self, arena: &'a mut [u8]) -> Result<&'a mut [u8], BinderError> {
        let end = self
            .offset
            .checked_add(self.size)
            .ok_or(BinderError::BufferOutOfBounds)?;
        if end > arena.len() {
            return Err(BinderError::BufferOutOfBounds);
        }
        Ok(&mut arena[self.offset..end])
    }
}
