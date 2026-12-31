//! Allocation descriptor metadata for Binder arena transaction buffers.

use super::defs::{align_up_usize, BINDER_ALLOC_ALIGN};
use super::error::BinderError;

/// Metadata describing an active buffer allocated inside a process's `mmap` arena.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Allocation {
    /// Byte offset from the start of the process's `mmap` arena.
    pub offset: usize,
    /// Total allocated size in bytes (aligned to `BINDER_ALLOC_ALIGN`).
    pub size: usize,
    /// Primary payload length in bytes before alignment padding and offsets table.
    pub data_size: usize,
    /// Byte offset relative to [`Self::offset`] where the 8-byte-aligned object-offsets table begins.
    pub offsets_offset: usize,
    /// Size of the embedded object-offsets region in bytes.
    pub offsets_size: usize,
    /// Extra bytes reserved for scatter-gather payload buffers.
    pub buffers_size: usize,
    /// Process ID that originated the transaction owning this buffer.
    pub sender_pid: i32,
    /// Userspace pointer corresponding to `arena_base + offset`.
    pub user_ptr: u64,
    /// When `true`, callers zero the buffer contents before returning memory on `BC_FREE_BUFFER`.
    pub clear_on_free: bool,
    /// Tracks whether this handle should be freed when released.
    pub free_on_drop: bool,
}

/// Byte layout of a transaction buffer inside a process's `mmap` arena.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocationLayout {
    /// Byte offset from the start of the process's `mmap` arena.
    pub offset: usize,
    /// Total allocated size in bytes (aligned to `BINDER_ALLOC_ALIGN`).
    pub size: usize,
    /// Primary payload length in bytes before alignment padding and offsets table.
    pub data_size: usize,
    /// Byte offset relative to [`Self::offset`] where the 8-byte-aligned object-offsets table begins.
    pub offsets_offset: usize,
    /// Size of the embedded object-offsets region in bytes.
    pub offsets_size: usize,
    /// Extra bytes reserved for scatter-gather payload buffers.
    pub buffers_size: usize,
}

/// Ownership and lifecycle metadata for a Binder arena allocation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocationMeta {
    /// Process ID that originated the transaction owning this buffer.
    pub sender_pid: i32,
    /// Userspace pointer corresponding to `arena_base + offset`.
    pub user_ptr: u64,
    /// When `true`, callers zero the buffer contents before returning memory on `BC_FREE_BUFFER`.
    pub clear_on_free: bool,
    /// Tracks whether this handle should be freed when released.
    pub free_on_drop: bool,
}

impl Allocation {
    /// Computes `(offsets_offset, total_size)` for a transaction buffer layout with
    /// `offsets_offset` explicitly aligned up to [`BINDER_ALLOC_ALIGN`] (8 bytes) from
    /// `data_size` so `data_offsets` never lands inside alignment padding.
    pub fn aligned_layout(
        data_size: usize,
        offsets_size: usize,
        buffers_size: usize,
    ) -> Result<(usize, usize), BinderError> {
        let offsets_offset =
            align_up_usize(data_size, BINDER_ALLOC_ALIGN).ok_or(BinderError::InvalidAllocation)?;
        let offsets_end = offsets_offset
            .checked_add(offsets_size)
            .ok_or(BinderError::InvalidAllocation)?;
        let buffers_offset =
            align_up_usize(offsets_end, BINDER_ALLOC_ALIGN).ok_or(BinderError::InvalidAllocation)?;
        let raw_total = buffers_offset
            .checked_add(buffers_size)
            .ok_or(BinderError::InvalidAllocation)?;
        let total_size =
            align_up_usize(raw_total, BINDER_ALLOC_ALIGN).ok_or(BinderError::InvalidAllocation)?;
        Ok((offsets_offset, total_size))
    }

    /// Constructs an [`Allocation`] descriptor with explicit `data_size` and 8-byte-aligned
    /// `offsets_offset`.
    pub const fn new_with_layout(layout: AllocationLayout, meta: AllocationMeta) -> Self {
        Self {
            offset: layout.offset,
            size: layout.size,
            data_size: layout.data_size,
            offsets_offset: layout.offsets_offset,
            offsets_size: layout.offsets_size,
            buffers_size: layout.buffers_size,
            sender_pid: meta.sender_pid,
            user_ptr: meta.user_ptr,
            clear_on_free: meta.clear_on_free,
            free_on_drop: meta.free_on_drop,
        }
    }

    /// Constructs an [`Allocation`] descriptor inferring `data_size` and `offsets_offset`
    /// from `(size, offsets_size, buffers_size)`.
    pub const fn new(
        offset: usize,
        size: usize,
        offsets_size: usize,
        buffers_size: usize,
        meta: AllocationMeta,
    ) -> Self {
        let data_size = size
            .saturating_sub(offsets_size)
            .saturating_sub(buffers_size);
        let offsets_offset = match align_up_usize(data_size, BINDER_ALLOC_ALIGN) {
            Some(aligned) if aligned.saturating_add(offsets_size).saturating_add(buffers_size) <= size => {
                aligned
            }
            _ => data_size,
        };
        Self {
            offset,
            size,
            data_size,
            offsets_offset,
            offsets_size,
            buffers_size,
            sender_pid: meta.sender_pid,
            user_ptr: meta.user_ptr,
            clear_on_free: meta.clear_on_free,
            free_on_drop: meta.free_on_drop,
        }
    }

    /// Returns the exclusive end byte offset (`offset + size`).
    pub const fn end_offset(&self) -> usize {
        self.offset.saturating_add(self.size)
    }

    /// Returns the primary payload byte length before alignment padding and offsets.
    pub const fn data_size(&self) -> usize {
        self.data_size
    }

    /// Returns the starting byte offset of the 8-byte-aligned object-offsets table within the arena.
    pub const fn offsets_start(&self) -> usize {
        self.offset.saturating_add(self.offsets_offset)
    }

    /// Returns the userspace virtual pointer to the 8-byte-aligned object-offsets table.
    pub const fn offsets_user_ptr(&self) -> u64 {
        self.user_ptr.saturating_add(self.offsets_offset as u64)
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
