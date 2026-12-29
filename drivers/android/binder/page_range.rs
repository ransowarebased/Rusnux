//! Tracks `PAGE_SIZE` backing pages for a process's `mmap` transaction arena.

use super::defs::{MAX_TRACKED_PAGES, PAGE_SIZE};
use super::error::BinderError;

const BITMAP_WORDS: usize = MAX_TRACKED_PAGES / 64;

/// Tracks mapped, unmapped, and shrinkable 4 KiB pages backing a Binder arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRangeTracker {
    arena_size: usize,
    total_pages: usize,
    mapped_bits: [u64; BITMAP_WORDS],
    shrinkable_bits: [u64; BITMAP_WORDS],
}

impl Default for PageRangeTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PageRangeTracker {
    /// Creates an empty tracker with no configured arena pages.
    pub const fn new() -> Self {
        Self {
            arena_size: 0,
            total_pages: 0,
            mapped_bits: [0; BITMAP_WORDS],
            shrinkable_bits: [0; BITMAP_WORDS],
        }
    }

    /// Configures the tracker for an arena of `arena_size` bytes (clamped to [`MAX_TRACKED_PAGES`]).
    pub fn configure(&mut self, arena_size: usize) {
        self.reset();
        self.arena_size = arena_size;
        let pages = arena_size.div_ceil(PAGE_SIZE);
        self.total_pages = pages.min(MAX_TRACKED_PAGES);
    }

    /// Resets page state and clears the configured arena size.
    pub fn reset(&mut self) {
        self.arena_size = 0;
        self.total_pages = 0;
        self.mapped_bits = [0; BITMAP_WORDS];
        self.shrinkable_bits = [0; BITMAP_WORDS];
    }

    /// Returns the total number of tracked pages in the configured arena.
    pub const fn total_pages(&self) -> usize {
        self.total_pages
    }

    /// Returns the number of pages currently marked mapped.
    pub fn mapped_count(&self) -> usize {
        self.mapped_bits
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum()
    }

    /// Returns the number of mapped pages currently marked as shrinkable.
    pub fn shrinkable_count(&self) -> usize {
        self.shrinkable_bits
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum()
    }

    /// Returns the number of tracked pages that are not currently mapped.
    pub fn unmapped_count(&self) -> usize {
        self.total_pages.saturating_sub(self.mapped_count())
    }

    /// Returns `true` if `page_idx` is within bounds and currently mapped.
    pub fn is_page_mapped(&self, page_idx: usize) -> bool {
        if page_idx >= self.total_pages {
            return false;
        }
        (self.mapped_bits[page_idx / 64] & (1u64 << (page_idx % 64))) != 0
    }

    /// Returns `true` if `page_idx` is within bounds and marked shrinkable.
    pub fn is_page_shrinkable(&self, page_idx: usize) -> bool {
        if page_idx >= self.total_pages {
            return false;
        }
        (self.shrinkable_bits[page_idx / 64] & (1u64 << (page_idx % 64))) != 0
    }

    /// Marks every page covering `[offset, offset + size)` as mapped and clears its shrinkable bit.
    ///
    /// Returns the number of pages that transitioned from unmapped to mapped.
    pub fn map_range(&mut self, offset: usize, size: usize) -> Result<usize, BinderError> {
        let (first, last) = self.page_span(offset, size)?;
        let mut newly_mapped = 0usize;
        for page in first..last {
            let word = page / 64;
            let bit = 1u64 << (page % 64);
            if (self.mapped_bits[word] & bit) == 0 {
                self.mapped_bits[word] |= bit;
                newly_mapped += 1;
            }
            self.shrinkable_bits[word] &= !bit;
        }
        Ok(newly_mapped)
    }

    /// Marks mapped pages covering `[offset, offset + size)` as shrinkable reclaim candidates.
    ///
    /// Returns the number of pages newly marked shrinkable.
    pub fn mark_shrinkable(&mut self, offset: usize, size: usize) -> Result<usize, BinderError> {
        let (first, last) = self.page_span(offset, size)?;
        let mut marked = 0usize;
        for page in first..last {
            let word = page / 64;
            let bit = 1u64 << (page % 64);
            if (self.mapped_bits[word] & bit) != 0 && (self.shrinkable_bits[word] & bit) == 0 {
                self.shrinkable_bits[word] |= bit;
                marked += 1;
            }
        }
        Ok(marked)
    }

    /// Unmaps all pages currently marked shrinkable and returns the reclaimed page count.
    pub fn reclaim_shrinkable(&mut self) -> usize {
        let mut reclaimed = 0usize;
        for word in 0..BITMAP_WORDS {
            let bits = self.shrinkable_bits[word];
            if bits != 0 {
                reclaimed += bits.count_ones() as usize;
                self.mapped_bits[word] &= !bits;
                self.shrinkable_bits[word] = 0;
            }
        }
        reclaimed
    }

    fn page_span(&self, offset: usize, size: usize) -> Result<(usize, usize), BinderError> {
        if size == 0 {
            return Err(BinderError::InvalidAllocation);
        }
        let end = offset
            .checked_add(size)
            .ok_or(BinderError::BufferOutOfBounds)?;
        if end > self.arena_size {
            return Err(BinderError::BufferOutOfBounds);
        }
        let first = offset / PAGE_SIZE;
        let last = end.div_ceil(PAGE_SIZE);
        if last > self.total_pages {
            return Err(BinderError::BufferOutOfBounds);
        }
        Ok((first, last))
    }
}
