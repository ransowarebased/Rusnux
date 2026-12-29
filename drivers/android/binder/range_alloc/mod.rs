//! Free-list range allocator with alignment, splitting, coalescing, and safety checks.

use super::defs::{align_up_usize, BINDER_ALLOC_ALIGN, MAX_FREE_RANGES};
use super::error::BinderError;

/// A contiguous unallocated byte span inside a process's `mmap` arena.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FreeRange {
    /// Starting byte offset relative to the arena base.
    pub offset: usize,
    /// Span length in bytes.
    pub size: usize,
}

/// Pure `no_std` first-fit free-list allocator managing offsets within a fixed arena.
#[derive(Clone, Copy, Debug)]
pub struct RangeAlloc {
    arena_size: usize,
    used_bytes: usize,
    peak_bytes: usize,
    free: [Option<FreeRange>; MAX_FREE_RANGES],
    free_len: usize,
}

impl Default for RangeAlloc {
    fn default() -> Self {
        Self::new(0)
    }
}

impl RangeAlloc {
    /// Creates a range allocator covering `arena_size` bytes (`0` disables allocations).
    pub const fn new(arena_size: usize) -> Self {
        let mut free = [None; MAX_FREE_RANGES];
        let free_len = if arena_size > 0 {
            free[0] = Some(FreeRange {
                offset: 0,
                size: arena_size,
            });
            1
        } else {
            0
        };
        Self {
            arena_size,
            used_bytes: 0,
            peak_bytes: 0,
            free,
            free_len,
        }
    }

    /// Reinitializes the allocator for a new arena of `arena_size` bytes.
    pub fn reset(&mut self, arena_size: usize) {
        *self = Self::new(arena_size);
    }

    /// Returns the total managed arena size in bytes.
    pub const fn arena_size(&self) -> usize {
        self.arena_size
    }

    /// Returns the total bytes currently allocated.
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Returns the total unallocated bytes remaining in the arena.
    pub const fn free_bytes(&self) -> usize {
        self.arena_size.saturating_sub(self.used_bytes)
    }

    /// Returns the peak bytes simultaneously allocated since creation or last reset.
    pub const fn peak_bytes(&self) -> usize {
        self.peak_bytes
    }

    /// Returns the number of disjoint free blocks currently tracked.
    pub const fn free_block_count(&self) -> usize {
        self.free_len
    }

    /// Allocates an 8-byte-aligned range of at least `size` bytes, returning its offset.
    pub fn alloc(&mut self, size: usize) -> Result<usize, BinderError> {
        if size == 0 {
            return Err(BinderError::InvalidAllocation);
        }
        let aligned = align_up_usize(size, BINDER_ALLOC_ALIGN).ok_or(BinderError::InvalidAllocation)?;
        if aligned > self.arena_size {
            return Err(BinderError::BufferOutOfBounds);
        }

        let mut found = None;
        for (i, slot) in self.free.iter().enumerate().take(self.free_len) {
            if let Some(blk) = *slot {
                if blk.size >= aligned {
                    found = Some((i, blk));
                    break;
                }
            }
        }
        let (idx, blk) = found.ok_or(BinderError::TableFull)?;
        let offset = blk.offset;
        if blk.size == aligned {
            for j in idx..self.free_len - 1 {
                self.free[j] = self.free[j + 1];
            }
            self.free[self.free_len - 1] = None;
            self.free_len -= 1;
        } else {
            self.free[idx] = Some(FreeRange {
                offset: blk.offset + aligned,
                size: blk.size - aligned,
            });
        }

        self.used_bytes = self.used_bytes.saturating_add(aligned);
        if self.used_bytes > self.peak_bytes {
            self.peak_bytes = self.used_bytes;
        }
        Ok(offset)
    }

    /// Frees a previously allocated range `[offset, offset + size)` and coalesces neighbors.
    ///
    /// Returns [`BinderError::BufferOutOfBounds`] for out-of-range spans and
    /// [`BinderError::DoubleFree`] if the span overlaps an already-free region.
    pub fn free(&mut self, offset: usize, size: usize) -> Result<(), BinderError> {
        if size == 0 || (offset % BINDER_ALLOC_ALIGN) != 0 {
            return Err(BinderError::InvalidAllocation);
        }
        let aligned = align_up_usize(size, BINDER_ALLOC_ALIGN).ok_or(BinderError::InvalidAllocation)?;
        let end = offset
            .checked_add(aligned)
            .ok_or(BinderError::BufferOutOfBounds)?;
        if end > self.arena_size {
            return Err(BinderError::BufferOutOfBounds);
        }

        let mut ins = self.free_len;
        for (i, slot) in self.free.iter().enumerate().take(self.free_len) {
            if let Some(blk) = *slot {
                let blk_end = blk.offset.saturating_add(blk.size);
                if offset < blk_end && blk.offset < end {
                    return Err(BinderError::DoubleFree);
                }
                if ins == self.free_len && blk.offset > offset {
                    ins = i;
                }
            }
        }

        let merge_left = if ins > 0 {
            matches!(self.free[ins - 1], Some(prev) if prev.offset.saturating_add(prev.size) == offset)
        } else {
            false
        };
        let merge_right = if ins < self.free_len {
            matches!(self.free[ins], Some(next) if end == next.offset)
        } else {
            false
        };

        match (merge_left, merge_right) {
            (true, true) => {
                if let (Some(prev), Some(next)) = (self.free[ins - 1], self.free[ins]) {
                    self.free[ins - 1] = Some(FreeRange {
                        offset: prev.offset,
                        size: prev.size + aligned + next.size,
                    });
                    for j in ins..self.free_len - 1 {
                        self.free[j] = self.free[j + 1];
                    }
                    self.free[self.free_len - 1] = None;
                    self.free_len -= 1;
                }
            }
            (true, false) => {
                if let Some(prev) = self.free[ins - 1] {
                    self.free[ins - 1] = Some(FreeRange {
                        offset: prev.offset,
                        size: prev.size + aligned,
                    });
                }
            }
            (false, true) => {
                if let Some(next) = self.free[ins] {
                    self.free[ins] = Some(FreeRange {
                        offset,
                        size: aligned + next.size,
                    });
                }
            }
            (false, false) => {
                if self.free_len >= MAX_FREE_RANGES {
                    return Err(BinderError::TableFull);
                }
                for j in (ins..self.free_len).rev() {
                    self.free[j + 1] = self.free[j];
                }
                self.free[ins] = Some(FreeRange {
                    offset,
                    size: aligned,
                });
                self.free_len += 1;
            }
        }

        self.used_bytes = self.used_bytes.saturating_sub(aligned);
        Ok(())
    }
}
