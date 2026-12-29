//! Tracks `PAGE_SIZE` backing pages and physical 4 KiB frame addresses for a Binder `mmap` arena.

use super::defs::{MAX_TRACKED_PAGES, PAGE_SIZE};
use super::error::BinderError;

const BITMAP_WORDS: usize = MAX_TRACKED_PAGES / 64;

/// Tracks mapped, unmapped, shrinkable, and physically backed 4 KiB pages for a Binder arena.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRangeTracker {
    arena_size: usize,
    total_pages: usize,
    mapped_bits: [u64; BITMAP_WORDS],
    shrinkable_bits: [u64; BITMAP_WORDS],
    phys_pages: [Option<u64>; MAX_TRACKED_PAGES],
}

impl Default for PageRangeTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl PageRangeTracker {
    /// Creates an empty tracker with no configured arena pages or backing frames.
    pub const fn new() -> Self {
        Self {
            arena_size: 0,
            total_pages: 0,
            mapped_bits: [0; BITMAP_WORDS],
            shrinkable_bits: [0; BITMAP_WORDS],
            phys_pages: [None; MAX_TRACKED_PAGES],
        }
    }

    /// Configures the tracker for an arena of `arena_size` bytes (clamped to [`MAX_TRACKED_PAGES`]).
    ///
    /// Callers replacing an arena that holds physical frames should drain them first via
    /// [`Self::take_all_pages`] or [`Self::drain_all_pages`].
    pub fn configure(&mut self, arena_size: usize) {
        self.reset();
        self.arena_size = arena_size;
        let pages = arena_size.div_ceil(PAGE_SIZE);
        self.total_pages = pages.min(MAX_TRACKED_PAGES);
    }

    /// Resets page state, clears backing physical frame references, and clears the arena size.
    pub fn reset(&mut self) {
        self.arena_size = 0;
        self.total_pages = 0;
        self.mapped_bits = [0; BITMAP_WORDS];
        self.shrinkable_bits = [0; BITMAP_WORDS];
        self.phys_pages.fill(None);
    }

    /// Returns the configured arena size in bytes.
    pub const fn arena_size(&self) -> usize {
        self.arena_size
    }

    /// Returns the total number of tracked pages in the configured arena.
    pub const fn total_pages(&self) -> usize {
        self.total_pages
    }

    /// Attaches physical 4 KiB frame address `pa` to `page_idx`, returning any previous PA.
    ///
    /// Returns `None` without modifying state if `page_idx >= self.total_pages()`.
    pub fn attach_page(&mut self, page_idx: usize, pa: u64) -> Option<u64> {
        if page_idx >= self.total_pages {
            return None;
        }
        self.phys_pages[page_idx].replace(pa)
    }

    /// Returns the physical 4 KiB frame address backing `page_idx`, if attached.
    pub fn page_phys(&self, page_idx: usize) -> Option<u64> {
        if page_idx >= self.total_pages {
            return None;
        }
        self.phys_pages[page_idx]
    }

    /// Returns the number of pages that currently have an attached physical frame address.
    pub fn attached_page_count(&self) -> usize {
        self.phys_pages[..self.total_pages]
            .iter()
            .flatten()
            .count()
    }

    /// Removes attached physical frame addresses into `out` and clears their mapped/shrinkable
    /// state, returning the number of frames written into `out`.
    ///
    /// If `out` is smaller than the number of attached pages, remaining pages stay tracked so
    /// callers can loop until this method returns `0`.
    pub fn take_all_pages(&mut self, out: &mut [Option<u64>]) -> usize {
        let mut taken = 0usize;
        for page in 0..self.total_pages {
            if taken >= out.len() {
                break;
            }
            if let Some(pa) = self.phys_pages[page].take() {
                out[taken] = Some(pa);
                let word = page / 64;
                let bit = 1u64 << (page % 64);
                self.mapped_bits[word] &= !bit;
                self.shrinkable_bits[word] &= !bit;
                taken += 1;
            }
        }
        taken
    }

    /// Removes all attached physical frame addresses, invoking `free_frame(pa)` for each,
    /// and returns the total number of frames freed.
    pub fn drain_all_pages<F: FnMut(u64)>(&mut self, mut free_frame: F) -> usize {
        let mut freed = 0usize;
        for page in 0..self.total_pages {
            if let Some(pa) = self.phys_pages[page].take() {
                let word = page / 64;
                let bit = 1u64 << (page % 64);
                self.mapped_bits[word] &= !bit;
                self.shrinkable_bits[word] &= !bit;
                free_frame(pa);
                freed += 1;
            }
        }
        freed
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
    ///
    /// Does not free attached physical frames; use [`Self::reclaim_shrinkable_with`] to return
    /// physical frames to a page allocator.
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

    /// Reclaims up to `max_pages` shrinkable pages, calling `free_frame(pa)` for each page
    /// that has an attached physical frame address.
    ///
    /// A physically backed page is only detached and unmarked when `free_frame(pa)` returns
    /// `true`. Shrinkable pages without an attached PA are unmarked directly.
    pub fn reclaim_shrinkable_with<F: FnMut(u64) -> bool>(
        &mut self,
        max_pages: usize,
        mut free_frame: F,
    ) -> usize {
        if max_pages == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        for page in 0..self.total_pages {
            if reclaimed >= max_pages {
                break;
            }
            let word = page / 64;
            let bit = 1u64 << (page % 64);
            if (self.shrinkable_bits[word] & bit) == 0 {
                continue;
            }
            match self.phys_pages[page] {
                Some(pa) => {
                    if free_frame(pa) {
                        self.phys_pages[page] = None;
                        self.mapped_bits[word] &= !bit;
                        self.shrinkable_bits[word] &= !bit;
                        reclaimed += 1;
                    }
                }
                None => {
                    self.mapped_bits[word] &= !bit;
                    self.shrinkable_bits[word] &= !bit;
                    reclaimed += 1;
                }
            }
        }
        reclaimed
    }

    /// Copies `src` into scattered 4 KiB physical pages starting at arena byte `offset`,
    /// invoking `copy_to_pa(pa, page_off, chunk)` for each contiguous page slice.
    ///
    /// Validates arena bounds and backing-page presence before issuing any writes.
    pub fn write_bytes<C: FnMut(u64, usize, &[u8])>(
        &self,
        offset: usize,
        src: &[u8],
        mut copy_to_pa: C,
    ) -> Result<(), BinderError> {
        if src.is_empty() {
            return Ok(());
        }
        let (first, last) = self.page_span(offset, src.len())?;
        self.ensure_pages_backed(first, last)?;

        let mut cur_off = offset;
        let mut written = 0usize;
        while written < src.len() {
            let page_idx = cur_off / PAGE_SIZE;
            let page_off = cur_off % PAGE_SIZE;
            let chunk = (PAGE_SIZE - page_off).min(src.len() - written);
            let pa = self.phys_pages[page_idx].ok_or(BinderError::BufferOutOfBounds)?;
            copy_to_pa(pa, page_off, &src[written..written + chunk]);
            cur_off += chunk;
            written += chunk;
        }
        Ok(())
    }

    /// Copies bytes from scattered 4 KiB physical pages starting at arena byte `offset` into
    /// `dst`, invoking `copy_from_pa(pa, page_off, chunk)` for each contiguous page slice.
    ///
    /// Validates arena bounds and backing-page presence before issuing any reads.
    pub fn read_bytes<C: FnMut(u64, usize, &mut [u8])>(
        &self,
        offset: usize,
        dst: &mut [u8],
        mut copy_from_pa: C,
    ) -> Result<(), BinderError> {
        if dst.is_empty() {
            return Ok(());
        }
        let (first, last) = self.page_span(offset, dst.len())?;
        self.ensure_pages_backed(first, last)?;

        let mut cur_off = offset;
        let mut read = 0usize;
        while read < dst.len() {
            let page_idx = cur_off / PAGE_SIZE;
            let page_off = cur_off % PAGE_SIZE;
            let chunk = (PAGE_SIZE - page_off).min(dst.len() - read);
            let pa = self.phys_pages[page_idx].ok_or(BinderError::BufferOutOfBounds)?;
            copy_from_pa(pa, page_off, &mut dst[read..read + chunk]);
            cur_off += chunk;
            read += chunk;
        }
        Ok(())
    }

    /// Zeroes `len` bytes across scattered 4 KiB physical pages starting at arena byte `offset`,
    /// invoking `zero_pa_slice(pa, page_off, chunk_len)` for each contiguous page slice.
    ///
    /// Validates arena bounds and backing-page presence before issuing any zeroes.
    pub fn zero_range<Z: FnMut(u64, usize, usize)>(
        &self,
        offset: usize,
        len: usize,
        mut zero_pa_slice: Z,
    ) -> Result<(), BinderError> {
        if len == 0 {
            return Ok(());
        }
        let (first, last) = self.page_span(offset, len)?;
        self.ensure_pages_backed(first, last)?;

        let mut cur_off = offset;
        let mut remaining = len;
        while remaining > 0 {
            let page_idx = cur_off / PAGE_SIZE;
            let page_off = cur_off % PAGE_SIZE;
            let chunk = (PAGE_SIZE - page_off).min(remaining);
            let pa = self.phys_pages[page_idx].ok_or(BinderError::BufferOutOfBounds)?;
            zero_pa_slice(pa, page_off, chunk);
            cur_off += chunk;
            remaining -= chunk;
        }
        Ok(())
    }

    fn ensure_pages_backed(&self, first: usize, last: usize) -> Result<(), BinderError> {
        if self.phys_pages[first..last].iter().any(Option::is_none) {
            return Err(BinderError::BufferOutOfBounds);
        }
        Ok(())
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
