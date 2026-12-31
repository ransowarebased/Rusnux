//! Android `ashmem` (`/dev/ashmem`) ABI constants, partial-range pin/unpin state tracker,
//! ioctl dispatcher, multi-region table, optional backing-slice helpers, and (with the
//! `alloc` feature) page-backed runtime entries with global LRU shrinker support.
//!
//! # Locking order (reclaim deadlock avoidance)
//! Callers integrating `ashmem` with virtual memory management and memory-pressure
//! reclaim must acquire locks strictly in the order:
//! `mm/VMA -> per-region -> global LRU`.
//! Shrinker scan callbacks must use `try_lock` (bailing out immediately on contention)
//! and must never allocate pages or trigger nested reclaim while holding the global LRU lock.

use rusnux_uapi::asm_generic::ioctl::{io, ior, iow};

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

/// Page size in bytes used for ashmem range validation and page-backed storage (4 KiB).
pub const ASHMEM_PAGE_SIZE: usize = 4096;
/// Bitmask for sub-page offsets within an [`ASHMEM_PAGE_SIZE`] page.
pub const ASHMEM_PAGE_MASK: usize = ASHMEM_PAGE_SIZE - 1;

/// ioctl magic byte for `/dev/ashmem` (`0x77` / `'w'`).
pub const ASHMEM_IOC_MAGIC: u8 = 0x77;
/// Maximum ashmem name length in bytes, including trailing NUL.
pub const ASHMEM_NAME_LEN: usize = 256;
/// Maximum ashmem name length including the `"dev/ashmem/"` prefix.
pub const ASHMEM_FULL_NAME_LEN: usize = ASHMEM_NAME_LEN + 12;

/// Return value indicating the affected range was not purged while unpinned.
pub const ASHMEM_NOT_PURGED: i32 = 0;
/// Return value indicating at least part of the range was purged while unpinned.
pub const ASHMEM_WAS_PURGED: i32 = 1;

/// Return value from `ASHMEM_GET_PIN_STATUS` when any byte in the range is unpinned.
pub const ASHMEM_IS_UNPINNED: i32 = 0;
/// Return value from `ASHMEM_GET_PIN_STATUS` when the entire range is pinned.
pub const ASHMEM_IS_PINNED: i32 = 1;

/// Sets the debug name of an ashmem region (`ASHMEM_SET_NAME`).
pub const ASHMEM_SET_NAME: u32 = iow::<[u8; ASHMEM_NAME_LEN]>(ASHMEM_IOC_MAGIC, 1);
/// Reads the debug name of an ashmem region (`ASHMEM_GET_NAME`).
pub const ASHMEM_GET_NAME: u32 = ior::<[u8; ASHMEM_NAME_LEN]>(ASHMEM_IOC_MAGIC, 2);
/// Sets the immutable size of an ashmem region in bytes (`ASHMEM_SET_SIZE`).
pub const ASHMEM_SET_SIZE: u32 = iow::<usize>(ASHMEM_IOC_MAGIC, 3);
/// Queries the size of an ashmem region in bytes (`ASHMEM_GET_SIZE`).
pub const ASHMEM_GET_SIZE: u32 = io(ASHMEM_IOC_MAGIC, 4);
/// Restricts the allowed `PROT_*` mapping mask of a region (`ASHMEM_SET_PROT_MASK`).
pub const ASHMEM_SET_PROT_MASK: u32 = iow::<usize>(ASHMEM_IOC_MAGIC, 5);
/// Queries the current `PROT_*` mapping mask of a region (`ASHMEM_GET_PROT_MASK`).
pub const ASHMEM_GET_PROT_MASK: u32 = io(ASHMEM_IOC_MAGIC, 6);
/// Re-pins a byte subrange and reports whether it was purged (`ASHMEM_PIN`).
pub const ASHMEM_PIN: u32 = iow::<AshmemPin>(ASHMEM_IOC_MAGIC, 7);
/// Marks a byte subrange as reclaimable (`ASHMEM_UNPIN`).
pub const ASHMEM_UNPIN: u32 = iow::<AshmemPin>(ASHMEM_IOC_MAGIC, 8);
/// Queries whether a byte subrange is pinned or unpinned (`ASHMEM_GET_PIN_STATUS`).
pub const ASHMEM_GET_PIN_STATUS: u32 = io(ASHMEM_IOC_MAGIC, 9);
/// Purges all unpinned ashmem caches globally (`ASHMEM_PURGE_ALL_CACHES`).
pub const ASHMEM_PURGE_ALL_CACHES: u32 = io(ASHMEM_IOC_MAGIC, 10);

/// Default `PROT_READ | PROT_WRITE | PROT_EXEC` mask matching Android ashmem defaults.
pub const ASHMEM_DEFAULT_PROT_MASK: usize = 0x7;

/// ABI-exact `struct ashmem_pin`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AshmemPin {
    /// Starting byte offset within the region (must be 4 KiB page-aligned).
    pub offset: u32,
    /// Length in bytes (must be 4 KiB page-aligned), or `0` to cover through `PAGE_ALIGN(size)`.
    pub len: u32,
}

/// Typed argument wrapper for [`AshmemRegion::ioctl`] / [`AshmemRegion::dispatch_ioctl`].
pub enum AshmemIoctlArg<'a> {
    /// No argument payload (e.g., `ASHMEM_GET_SIZE`, `ASHMEM_PURGE_ALL_CACHES`).
    None,
    /// Input region name bytes for `ASHMEM_SET_NAME`.
    Name(&'a [u8]),
    /// Output buffer receiving the region name for `ASHMEM_GET_NAME`.
    NameOut(&'a mut [u8; ASHMEM_NAME_LEN]),
    /// Region size in bytes for `ASHMEM_SET_SIZE`.
    Size(usize),
    /// Protection bitmask for `ASHMEM_SET_PROT_MASK`.
    ProtMask(usize),
    /// Range descriptor for `ASHMEM_PIN`, `ASHMEM_UNPIN`, or `ASHMEM_GET_PIN_STATUS`.
    Pin(AshmemPin),
}

/// Errors returned by [`AshmemRegion`], [`AshmemTable`], and runtime table operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AshmemError {
    /// Region size or backing storage was already configured.
    AlreadySized,
    /// Operation requires the region size to be set first.
    NotSized,
    /// Size or byte range is zero, unaligned, overflows, or exceeds the region bounds.
    InvalidRange,
    /// Requested protection mask attempts to add permissions not previously allowed.
    InvalidProtMask,
    /// Supplied [`AshmemIoctlArg`] variant did not match the ioctl command, or region is immutable.
    InvalidArg,
    /// Unrecognized `/dev/ashmem` ioctl command number.
    UnsupportedIoctl,
    /// Region name exceeds [`ASHMEM_NAME_LEN`] - 1 bytes before NUL termination.
    NameTooLong,
    /// Fixed-capacity unpinned range tracker is full.
    RangeTableFull,
    /// No backing slice is attached for direct read/write access.
    NoBacking,
    /// Frame allocation callback returned `None` (out of memory).
    NoMemory,
    /// Region table has no free slots.
    TableFull,
    /// Region handle was not found in the table.
    NotFound,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct UnpinnedRange {
    start: usize,
    end: usize,
    purged: bool,
}

const MAX_UNPINNED_RANGES: usize = 32;

#[inline]
const fn page_align_up(size: usize) -> Option<usize> {
    match size.checked_add(ASHMEM_PAGE_MASK) {
        Some(v) => Some(v & !ASHMEM_PAGE_MASK),
        None => None,
    }
}

/// Metadata, partial-range pin/unpin tracker, and backing descriptor for one `/dev/ashmem` fd.
pub struct AshmemRegion {
    name: [u8; ASHMEM_NAME_LEN],
    name_len: usize,
    size: usize,
    prot_mask: usize,
    map_count: usize,
    has_backing: bool,
    backing_phys: Option<u64>,
    backing_ptr: Option<*mut u8>,
    backing_len: usize,
    unpinned: [Option<UnpinnedRange>; MAX_UNPINNED_RANGES],
}

// SAFETY: `backing_ptr` is only dereferenced through `&self` / `&mut self` (so Rust's
// aliasing rules prevent concurrent unsynchronized mutation of the same `AshmemRegion`),
// is cleared on `Drop`, and callers of `unsafe fn attach_backing_slice` must keep the
// backing memory valid and unaliased until `detach_backing_slice` is called or the region drops.
unsafe impl Send for AshmemRegion {}

impl Drop for AshmemRegion {
    fn drop(&mut self) {
        self.detach_backing_slice();
    }
}

impl Default for AshmemRegion {
    fn default() -> Self {
        Self::new()
    }
}

impl AshmemRegion {
    /// Creates an empty, unsized ashmem region with [`ASHMEM_DEFAULT_PROT_MASK`].
    pub const fn new() -> Self {
        Self {
            name: [0; ASHMEM_NAME_LEN],
            name_len: 0,
            size: 0,
            prot_mask: ASHMEM_DEFAULT_PROT_MASK,
            map_count: 0,
            has_backing: false,
            backing_phys: None,
            backing_ptr: None,
            backing_len: 0,
            unpinned: [None; MAX_UNPINNED_RANGES],
        }
    }

    /// Sets the region name up to the first NUL byte or end of `bytes`.
    ///
    /// Fails with [`AshmemError::InvalidArg`] once backing storage exists or the region is mapped.
    pub fn set_name(&mut self, bytes: &[u8]) -> Result<(), AshmemError> {
        if self.has_backing || self.map_count > 0 {
            return Err(AshmemError::InvalidArg);
        }
        let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        if len >= ASHMEM_NAME_LEN {
            return Err(AshmemError::NameTooLong);
        }
        self.name.fill(0);
        self.name[..len].copy_from_slice(&bytes[..len]);
        self.name_len = len;
        Ok(())
    }

    /// Returns the stored region name without trailing NUL padding.
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    /// Copies the region name into `out`, zero-filling the remainder of the buffer.
    pub fn copy_name_out(&self, out: &mut [u8; ASHMEM_NAME_LEN]) {
        out.fill(0);
        out[..self.name_len].copy_from_slice(&self.name[..self.name_len]);
    }

    /// Sets the region size in bytes.
    ///
    /// Fails with [`AshmemError::InvalidArg`] once backing storage exists or the region is mapped,
    /// and with [`AshmemError::AlreadySized`] if already sized before mapping.
    pub fn set_size(&mut self, size: usize) -> Result<(), AshmemError> {
        if self.has_backing || self.map_count > 0 {
            return Err(AshmemError::InvalidArg);
        }
        if self.size != 0 {
            return Err(AshmemError::AlreadySized);
        }
        if size == 0 {
            return Err(AshmemError::InvalidRange);
        }
        self.size = size;
        Ok(())
    }

    /// Returns the configured region size in bytes (`0` if unsized).
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Returns the region size rounded up to [`ASHMEM_PAGE_SIZE`] (`0` if unsized or on overflow).
    pub const fn page_aligned_size(&self) -> usize {
        if self.size == 0 {
            return 0;
        }
        match page_align_up(self.size) {
            Some(v) => v,
            None => 0,
        }
    }

    /// Restricts the allowed mapping protection mask; new bits cannot be added.
    pub fn set_prot_mask(&mut self, mask: usize) -> Result<(), AshmemError> {
        if (mask & !self.prot_mask) != 0 {
            return Err(AshmemError::InvalidProtMask);
        }
        self.prot_mask = mask;
        Ok(())
    }

    /// Returns the current allowed `PROT_*` mapping mask.
    pub const fn prot_mask(&self) -> usize {
        self.prot_mask
    }

    /// Returns the number of active mappings referencing this region.
    pub const fn map_count(&self) -> usize {
        self.map_count
    }

    /// Returns `true` if at least one active mapping references this region.
    pub const fn is_mapped(&self) -> bool {
        self.map_count > 0
    }

    /// Returns `true` if backing storage has been allocated or attached for this region.
    pub const fn has_backing(&self) -> bool {
        self.has_backing || self.backing_phys.is_some() || self.backing_ptr.is_some()
    }

    /// Updates the backing-allocated flag (locking `set_name`/`set_size` once `true`).
    pub fn set_has_backing(&mut self, has: bool) {
        self.has_backing = has;
    }

    /// Increments the active mapping count and marks the region as backed.
    pub fn inc_map(&mut self) {
        self.map_count = self.map_count.saturating_add(1);
        self.has_backing = true;
    }

    /// Decrements the active mapping count (saturating at zero).
    pub fn dec_map(&mut self) {
        self.map_count = self.map_count.saturating_sub(1);
    }

    /// Records the physical base address of external backing memory for this region.
    pub fn attach_backing(&mut self, phys_addr: u64) {
        self.backing_phys = Some(phys_addr);
        self.has_backing = true;
    }

    /// Returns the attached physical backing address, if any.
    pub const fn backing_phys(&self) -> Option<u64> {
        self.backing_phys
    }

    /// Attaches an in-kernel mutable backing slice for direct `read`/`write` operations.
    ///
    /// [`Drop`] automatically calls [`Self::detach_backing_slice`] to clear the stored pointer.
    ///
    /// # Safety
    /// The caller must ensure `slice` stays valid and unaliased for as long as this
    /// `AshmemRegion` may call [`Self::read`] or [`Self::write`], and until
    /// [`Self::detach_backing_slice`] is called or this `AshmemRegion` is dropped.
    pub unsafe fn attach_backing_slice(&mut self, slice: &mut [u8]) {
        self.backing_ptr = Some(slice.as_mut_ptr());
        self.backing_len = slice.len();
        self.has_backing = true;
        if self.size == 0 {
            self.size = slice.len();
        }
    }

    /// Detaches any attached backing slice, clearing the stored raw pointer and length.
    ///
    /// Also invoked automatically when this `AshmemRegion` is dropped.
    pub fn detach_backing_slice(&mut self) {
        self.backing_ptr = None;
        self.backing_len = 0;
    }

    /// Reads bytes from the attached backing slice starting at `offset`.
    pub fn read(&self, offset: usize, out: &mut [u8]) -> Result<usize, AshmemError> {
        let ptr = self.backing_ptr.ok_or(AshmemError::NoBacking)?;
        let limit = self.size.min(self.backing_len);
        if offset > limit {
            return Err(AshmemError::InvalidRange);
        }
        let n = out.len().min(limit - offset);
        if n > 0 {
            // SAFETY: `offset + n <= limit <= self.backing_len` and `n <= out.len()`.
            // Per `attach_backing_slice`'s contract, `ptr[..backing_len]` remains valid and
            // unaliased, so it cannot overlap the caller's `&mut [u8]` buffer `out`.
            unsafe {
                core::ptr::copy_nonoverlapping(ptr.add(offset), out.as_mut_ptr(), n);
            }
        }
        Ok(n)
    }

    /// Writes bytes into the attached backing slice starting at `offset`.
    pub fn write(&mut self, offset: usize, data: &[u8]) -> Result<usize, AshmemError> {
        let ptr = self.backing_ptr.ok_or(AshmemError::NoBacking)?;
        let limit = self.size.min(self.backing_len);
        if offset > limit {
            return Err(AshmemError::InvalidRange);
        }
        let n = data.len().min(limit - offset);
        if n > 0 {
            // SAFETY: `offset + n <= limit <= self.backing_len` and `n <= data.len()`.
            // Per `attach_backing_slice`'s contract, `ptr[..backing_len]` remains valid and
            // unaliased for writes, so it cannot overlap the caller's `&[u8]` slice `data`.
            unsafe {
                core::ptr::copy_nonoverlapping(data.as_ptr(), ptr.add(offset), n);
            }
        }
        Ok(n)
    }

    fn resolve_range(&self, pin: AshmemPin) -> Result<(usize, usize), AshmemError> {
        if self.size == 0 {
            return Err(AshmemError::NotSized);
        }
        let aligned_size = page_align_up(self.size).ok_or(AshmemError::InvalidRange)?;
        if ((pin.offset | pin.len) as usize) & ASHMEM_PAGE_MASK != 0 {
            return Err(AshmemError::InvalidRange);
        }
        if pin.len != 0 && u32::MAX - pin.offset < pin.len {
            return Err(AshmemError::InvalidRange);
        }
        let start = pin.offset as usize;
        if start >= aligned_size {
            return Err(AshmemError::InvalidRange);
        }
        let len = if pin.len == 0 {
            aligned_size - start
        } else {
            pin.len as usize
        };
        let end = start.checked_add(len).ok_or(AshmemError::InvalidRange)?;
        if end > aligned_size || start >= end {
            return Err(AshmemError::InvalidRange);
        }
        Ok((start, end))
    }

    /// Inserts an unpinned range, coalescing overlapping/adjacent ranges with matching `purged` state.
    pub fn unpin(&mut self, pin: AshmemPin) -> Result<i32, AshmemError> {
        let (mut new_start, mut new_end) = self.resolve_range(pin)?;
        let mut any_purged = false;
        let mut staged = self.unpinned;

        // First coalesce with any overlapping/adjacent unpinned ranges (or absorb purged status).
        loop {
            let mut merged = false;
            for slot in &mut staged {
                if let Some(r) = *slot {
                    let overlaps_or_touches = r.start <= new_end && r.end >= new_start;
                    if overlaps_or_touches && !r.purged {
                        new_start = new_start.min(r.start);
                        new_end = new_end.max(r.end);
                        *slot = None;
                        merged = true;
                    } else if r.start < new_end && r.end > new_start && r.purged {
                        any_purged = true;
                    }
                }
            }
            if !merged {
                break;
            }
        }

        // If any overlapping range was purged, trim it so we don't duplicate ranges.
        let mut pending_split: Option<UnpinnedRange> = None;
        for slot in &mut staged {
            if let Some(r) = *slot {
                if r.purged && r.start < new_end && r.end > new_start {
                    if r.start < new_start && r.end > new_end {
                        *slot = Some(UnpinnedRange {
                            start: r.start,
                            end: new_start,
                            purged: true,
                        });
                        pending_split = Some(UnpinnedRange {
                            start: new_end,
                            end: r.end,
                            purged: true,
                        });
                    } else if r.start < new_start {
                        *slot = Some(UnpinnedRange {
                            start: r.start,
                            end: new_start,
                            purged: true,
                        });
                    } else if r.end > new_end {
                        *slot = Some(UnpinnedRange {
                            start: new_end,
                            end: r.end,
                            purged: true,
                        });
                    } else {
                        *slot = None;
                    }
                }
            }
        }

        let slot = staged
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(AshmemError::RangeTableFull)?;
        *slot = Some(UnpinnedRange {
            start: new_start,
            end: new_end,
            purged: any_purged,
        });

        if let Some(extra) = pending_split {
            let extra_slot = staged
                .iter_mut()
                .find(|r| r.is_none())
                .ok_or(AshmemError::RangeTableFull)?;
            *extra_slot = Some(extra);
        }

        self.unpinned = staged;
        Ok(if any_purged {
            ASHMEM_WAS_PURGED
        } else {
            ASHMEM_NOT_PURGED
        })
    }

    /// Re-pins `[offset, offset+len)`, accurately splitting partially overlapping unpinned ranges.
    pub fn pin(&mut self, pin: AshmemPin) -> Result<i32, AshmemError> {
        let (start, end) = self.resolve_range(pin)?;
        let mut was_purged = false;
        let mut staged = self.unpinned;
        let mut right_splits: [Option<UnpinnedRange>; MAX_UNPINNED_RANGES] =
            [None; MAX_UNPINNED_RANGES];
        let mut split_count = 0usize;

        for slot in &mut staged {
            if let Some(r) = *slot {
                if r.start < end && r.end > start {
                    if r.purged {
                        was_purged = true;
                    }
                    if r.start < start && r.end > end {
                        // Middle carve-out: keep left half in place, push right half into free slot.
                        *slot = Some(UnpinnedRange {
                            start: r.start,
                            end: start,
                            purged: r.purged,
                        });
                        if split_count < MAX_UNPINNED_RANGES {
                            right_splits[split_count] = Some(UnpinnedRange {
                                start: end,
                                end: r.end,
                                purged: r.purged,
                            });
                            split_count += 1;
                        } else {
                            return Err(AshmemError::RangeTableFull);
                        }
                    } else if r.start < start {
                        // Trim right side.
                        *slot = Some(UnpinnedRange {
                            start: r.start,
                            end: start,
                            purged: r.purged,
                        });
                    } else if r.end > end {
                        // Trim left side.
                        *slot = Some(UnpinnedRange {
                            start: end,
                            end: r.end,
                            purged: r.purged,
                        });
                    } else {
                        // Completely covered by pinned range.
                        *slot = None;
                    }
                }
            }
        }

        for extra in right_splits.iter().take(split_count).flatten().copied() {
            let free = staged
                .iter_mut()
                .find(|s| s.is_none())
                .ok_or(AshmemError::RangeTableFull)?;
            *free = Some(extra);
        }

        self.unpinned = staged;
        Ok(if was_purged {
            ASHMEM_WAS_PURGED
        } else {
            ASHMEM_NOT_PURGED
        })
    }

    /// Returns `ASHMEM_IS_UNPINNED` if any byte in `pin` is unpinned, else `ASHMEM_IS_PINNED`.
    pub fn get_pin_status(&self, pin: AshmemPin) -> Result<i32, AshmemError> {
        let (start, end) = self.resolve_range(pin)?;
        let is_unpinned = self
            .unpinned
            .iter()
            .flatten()
            .any(|r| r.start < end && r.end > start);
        Ok(if is_unpinned {
            ASHMEM_IS_UNPINNED
        } else {
            ASHMEM_IS_PINNED
        })
    }

    /// Returns the number of tracked unpinned range fragments.
    pub fn unpinned_range_count(&self) -> usize {
        self.unpinned.iter().flatten().count()
    }

    /// Returns `true` if `page_idx` lies inside an unpinned, not-yet-purged range.
    pub fn has_unpinned_unpurged_page(&self, page_idx: usize) -> bool {
        let Some(start) = page_idx.checked_mul(ASHMEM_PAGE_SIZE) else {
            return false;
        };
        let Some(end) = start.checked_add(ASHMEM_PAGE_SIZE) else {
            return false;
        };
        self.unpinned
            .iter()
            .flatten()
            .any(|r| !r.purged && r.start < end && r.end > start)
    }

    /// Marks the overlapping unpinned subrange `[start, end)` (byte offsets) as purged.
    ///
    /// Splits partially overlapping unpinned ranges when slots are available; if the fixed
    /// range table is full, conservatively marks the enclosing range purged so evicted
    /// pages are never falsely reported as `ASHMEM_NOT_PURGED`.
    pub fn mark_range_purged(&mut self, start: usize, end: usize) -> bool {
        if start >= end {
            return false;
        }
        let mut changed = false;
        let mut extras: [Option<UnpinnedRange>; MAX_UNPINNED_RANGES] = [None; MAX_UNPINNED_RANGES];
        let mut extra_count = 0usize;

        for slot in &mut self.unpinned {
            if let Some(r) = *slot {
                if !r.purged && r.start < end && r.end > start {
                    changed = true;
                    if r.start >= start && r.end <= end {
                        *slot = Some(UnpinnedRange {
                            start: r.start,
                            end: r.end,
                            purged: true,
                        });
                    } else if r.start < start && r.end > end {
                        if extra_count + 2 <= MAX_UNPINNED_RANGES {
                            *slot = Some(UnpinnedRange {
                                start: r.start,
                                end: start,
                                purged: false,
                            });
                            extras[extra_count] = Some(UnpinnedRange {
                                start,
                                end,
                                purged: true,
                            });
                            extras[extra_count + 1] = Some(UnpinnedRange {
                                start: end,
                                end: r.end,
                                purged: false,
                            });
                            extra_count += 2;
                        } else {
                            *slot = Some(UnpinnedRange {
                                start: r.start,
                                end: r.end,
                                purged: true,
                            });
                        }
                    } else if r.start < start {
                        if extra_count < MAX_UNPINNED_RANGES {
                            *slot = Some(UnpinnedRange {
                                start: r.start,
                                end: start,
                                purged: false,
                            });
                            extras[extra_count] = Some(UnpinnedRange {
                                start,
                                end: r.end,
                                purged: true,
                            });
                            extra_count += 1;
                        } else {
                            *slot = Some(UnpinnedRange {
                                start: r.start,
                                end: r.end,
                                purged: true,
                            });
                        }
                    } else if extra_count < MAX_UNPINNED_RANGES {
                        *slot = Some(UnpinnedRange {
                            start: r.start,
                            end,
                            purged: true,
                        });
                        extras[extra_count] = Some(UnpinnedRange {
                            start: end,
                            end: r.end,
                            purged: false,
                        });
                        extra_count += 1;
                    } else {
                        *slot = Some(UnpinnedRange {
                            start: r.start,
                            end: r.end,
                            purged: true,
                        });
                    }
                }
            }
        }

        let mut inserted = 0usize;
        for extra in extras.iter().take(extra_count).flatten().copied() {
            if let Some(free) = self.unpinned.iter_mut().find(|s| s.is_none()) {
                *free = Some(extra);
                inserted += 1;
            } else {
                // Conservative fallback: mark any remaining unpurged overlapping range purged.
                for r in self.unpinned.iter_mut().flatten() {
                    if !r.purged && r.start < end && r.end > start {
                        r.purged = true;
                    }
                }
                break;
            }
        }
        let _ = inserted;
        changed
    }

    /// Marks all currently unpinned ranges as purged and returns number of ranges purged.
    pub fn purge_unpinned(&mut self) -> usize {
        let mut count = 0;
        for r in self.unpinned.iter_mut().flatten() {
            if !r.purged {
                r.purged = true;
                count += 1;
            }
        }
        count
    }

    /// Dispatches all 10 Android `/dev/ashmem` ioctl commands.
    pub fn ioctl(&mut self, cmd: u32, arg: &mut AshmemIoctlArg<'_>) -> Result<i32, AshmemError> {
        match cmd {
            ASHMEM_SET_NAME => match arg {
                AshmemIoctlArg::Name(bytes) => {
                    self.set_name(bytes)?;
                    Ok(0)
                }
                _ => Err(AshmemError::InvalidArg),
            },
            ASHMEM_GET_NAME => match arg {
                AshmemIoctlArg::NameOut(out) => {
                    self.copy_name_out(out);
                    Ok(0)
                }
                _ => Err(AshmemError::InvalidArg),
            },
            ASHMEM_SET_SIZE => match arg {
                AshmemIoctlArg::Size(sz) => {
                    self.set_size(*sz)?;
                    Ok(0)
                }
                _ => Err(AshmemError::InvalidArg),
            },
            ASHMEM_GET_SIZE => i32::try_from(self.size()).map_err(|_| AshmemError::InvalidArg),
            ASHMEM_SET_PROT_MASK => match arg {
                AshmemIoctlArg::ProtMask(mask) => {
                    self.set_prot_mask(*mask)?;
                    Ok(0)
                }
                _ => Err(AshmemError::InvalidArg),
            },
            ASHMEM_GET_PROT_MASK => {
                i32::try_from(self.prot_mask()).map_err(|_| AshmemError::InvalidArg)
            }
            ASHMEM_PIN => match arg {
                AshmemIoctlArg::Pin(pin) => self.pin(*pin),
                _ => Err(AshmemError::InvalidArg),
            },
            ASHMEM_UNPIN => match arg {
                AshmemIoctlArg::Pin(pin) => self.unpin(*pin),
                _ => Err(AshmemError::InvalidArg),
            },
            ASHMEM_GET_PIN_STATUS => {
                let pin = match arg {
                    AshmemIoctlArg::Pin(pin) => *pin,
                    AshmemIoctlArg::None => AshmemPin { offset: 0, len: 0 },
                    _ => return Err(AshmemError::InvalidArg),
                };
                self.get_pin_status(pin)
            }
            ASHMEM_PURGE_ALL_CACHES => {
                i32::try_from(self.purge_unpinned()).map_err(|_| AshmemError::InvalidArg)
            }
            _ => Err(AshmemError::UnsupportedIoctl),
        }
    }

    /// Alias for [`Self::ioctl`].
    pub fn dispatch_ioctl(
        &mut self,
        cmd: u32,
        arg: &mut AshmemIoctlArg<'_>,
    ) -> Result<i32, AshmemError> {
        self.ioctl(cmd, arg)
    }

    #[cfg(feature = "alloc")]
    fn covering_unpurged_page_range(&self, start: usize, end: usize) -> Option<(usize, usize)> {
        self.unpinned
            .iter()
            .flatten()
            .find(|r| !r.purged && r.start <= start && r.end >= end)
            .map(|r| (r.start / ASHMEM_PAGE_SIZE, r.end / ASHMEM_PAGE_SIZE))
    }
}

/// Fixed-capacity multi-region manager for concurrent `/dev/ashmem` instances.
pub struct AshmemTable<const N: usize = 32> {
    next_handle: u32,
    slots: [Option<(u32, AshmemRegion)>; N],
}

impl<const N: usize> Default for AshmemTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> AshmemTable<N> {
    /// Creates an empty region table with capacity `N`.
    pub const fn new() -> Self {
        Self {
            next_handle: 1,
            slots: [const { None }; N],
        }
    }

    /// Allocates a new region slot and returns its non-zero handle.
    pub fn create(&mut self) -> Result<u32, AshmemError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(AshmemError::TableFull)?;
        let handle = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        *slot = Some((handle, AshmemRegion::new()));
        Ok(handle)
    }

    /// Returns a shared reference to the region identified by `handle`, if open.
    pub fn get(&self, handle: u32) -> Option<&AshmemRegion> {
        self.slots
            .iter()
            .flatten()
            .find(|(h, _)| *h == handle)
            .map(|(_, r)| r)
    }

    /// Returns a mutable reference to the region identified by `handle`, if open.
    pub fn get_mut(&mut self, handle: u32) -> Option<&mut AshmemRegion> {
        self.slots
            .iter_mut()
            .flatten()
            .find(|(h, _)| *h == handle)
            .map(|(_, r)| r)
    }

    /// Removes the region identified by `handle`, returning `true` if it existed.
    pub fn close(&mut self, handle: u32) -> bool {
        if let Some(idx) = self
            .slots
            .iter()
            .position(|opt| matches!(opt, Some((h, _)) if *h == handle))
        {
            self.slots[idx] = None;
            true
        } else {
            false
        }
    }

    /// Returns the number of currently open regions in the table.
    pub fn open_count(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Purges all unpinned ranges across every open region, returning total purged range count.
    pub fn purge_all_caches(&mut self) -> usize {
        let mut total = 0;
        for slot in self.slots.iter_mut().flatten() {
            total += slot.1.purge_unpinned();
        }
        total
    }
}

/// Runtime entry combining an [`AshmemRegion`] with lazily allocated 4 KiB physical page slots.
#[cfg(feature = "alloc")]
pub struct AshmemEntry {
    /// Underlying ashmem metadata, protection mask, and unpinned range tracker.
    pub region: Box<AshmemRegion>,
    pages: Vec<Option<u64>>,
    refs: usize,
}

#[cfg(feature = "alloc")]
impl AshmemEntry {
    fn new() -> Self {
        Self {
            region: Box::new(AshmemRegion::new()),
            pages: Vec::new(),
            refs: 1,
        }
    }

    /// Returns a shared reference to the underlying [`AshmemRegion`].
    pub fn region(&self) -> &AshmemRegion {
        &self.region
    }

    /// Returns a mutable reference to the underlying [`AshmemRegion`].
    pub fn region_mut(&mut self) -> &mut AshmemRegion {
        &mut self.region
    }

    /// Returns the open file-descriptor reference count for this entry.
    pub fn refs(&self) -> usize {
        self.refs
    }

    /// Returns the number of active mappings referencing this entry.
    pub fn map_count(&self) -> usize {
        self.region.map_count()
    }

    /// Returns `true` if at least one active mapping references this entry.
    pub fn is_mapped(&self) -> bool {
        self.region.is_mapped()
    }

    /// Returns `true` if backing pages or external backing have been attached.
    pub fn has_backing(&self) -> bool {
        self.region.has_backing() || self.allocated_page_count() > 0
    }

    /// Increments the active mapping count and marks the region as backed.
    pub fn inc_map(&mut self) {
        self.region.inc_map();
    }

    /// Decrements the active mapping count (saturating at zero).
    pub fn dec_map(&mut self) {
        self.region.dec_map();
    }

    /// Returns the total number of 4 KiB page slots implied by the region size.
    pub fn page_count(&self) -> usize {
        self.region.page_aligned_size() / ASHMEM_PAGE_SIZE
    }

    /// Returns the number of currently allocated physical 4 KiB frames in this entry.
    pub fn allocated_page_count(&self) -> usize {
        self.pages.iter().flatten().count()
    }

    /// Returns the physical address backing `page_idx`, if allocated and not purged.
    pub fn page_phys(&self, page_idx: usize) -> Option<u64> {
        self.pages.get(page_idx).copied().flatten()
    }

    fn clear_page(&mut self, page_idx: usize) -> Option<u64> {
        self.pages.get_mut(page_idx).and_then(Option::take)
    }

    /// Attaches a caller-provided 4 KiB page-aligned physical frame to `page_idx`.
    pub fn attach_page(&mut self, page_idx: usize, pa: u64) -> Result<(), AshmemError> {
        if self.region.size() == 0 {
            return Err(AshmemError::NotSized);
        }
        if page_idx >= self.page_count() {
            return Err(AshmemError::InvalidRange);
        }
        if (pa as usize) & ASHMEM_PAGE_MASK != 0 {
            return Err(AshmemError::InvalidArg);
        }
        if self.pages.len() <= page_idx {
            self.pages.resize(page_idx + 1, None);
        }
        self.pages[page_idx] = Some(pa);
        self.region.set_has_backing(true);
        Ok(())
    }

    /// Returns the physical address for `page_idx`, allocating and zeroing a frame lazily if absent.
    pub fn ensure_page<A, Z>(
        &mut self,
        page_idx: usize,
        mut alloc_frame: A,
        mut zero_pa: Z,
    ) -> Result<u64, AshmemError>
    where
        A: FnMut() -> Option<u64>,
        Z: FnMut(u64),
    {
        if self.region.size() == 0 {
            return Err(AshmemError::NotSized);
        }
        if page_idx >= self.page_count() {
            return Err(AshmemError::InvalidRange);
        }
        if let Some(pa) = self.page_phys(page_idx) {
            return Ok(pa);
        }
        let pa = alloc_frame().ok_or(AshmemError::NoMemory)?;
        if (pa as usize) & ASHMEM_PAGE_MASK != 0 {
            return Err(AshmemError::InvalidArg);
        }
        zero_pa(pa);
        if self.pages.len() <= page_idx {
            self.pages.resize(page_idx + 1, None);
        }
        self.pages[page_idx] = Some(pa);
        self.region.set_has_backing(true);
        Ok(pa)
    }

    /// Releases all allocated physical frames via `free_frame`, returning how many were freed.
    pub fn release_all_pages<F: FnMut(u64) -> bool>(&mut self, mut free_frame: F) -> usize {
        let mut freed = 0usize;
        for slot in &mut self.pages {
            if let Some(pa) = *slot {
                if free_frame(pa) {
                    *slot = None;
                    freed += 1;
                }
            }
        }
        freed
    }

    /// Reads up to `out.len()` bytes starting at `offset` from page-backed storage.
    ///
    /// Unallocated or shrinker-purged pages yield zeroes. `copy_from_pa(pa, page_off, dst)`
    /// copies bytes from the physical frame `pa` starting at byte offset `page_off` into `dst`.
    pub fn read_at<C>(
        &self,
        offset: usize,
        out: &mut [u8],
        mut copy_from_pa: C,
    ) -> Result<usize, AshmemError>
    where
        C: FnMut(u64, usize, &mut [u8]),
    {
        let region_size = self.region.size();
        if region_size == 0 || offset >= region_size {
            return Ok(0);
        }
        let total = out.len().min(region_size - offset);
        let mut done = 0usize;
        while done < total {
            let cur = offset + done;
            let pg = cur / ASHMEM_PAGE_SIZE;
            let page_off = cur % ASHMEM_PAGE_SIZE;
            let chunk = (total - done).min(ASHMEM_PAGE_SIZE - page_off);
            let dst = &mut out[done..done + chunk];
            if let Some(pa) = self.page_phys(pg) {
                copy_from_pa(pa, page_off, dst);
            } else {
                dst.fill(0);
            }
            done += chunk;
        }
        Ok(total)
    }

    /// Writes up to `data.len()` bytes starting at `offset` into lazily allocated 4 KiB frames.
    ///
    /// `copy_to_pa(pa, page_off, src)` writes `src` into physical frame `pa` at `page_off`.
    pub fn write_at<A, Z, C>(
        &mut self,
        offset: usize,
        data: &[u8],
        mut alloc_frame: A,
        mut zero_pa: Z,
        mut copy_to_pa: C,
    ) -> Result<usize, AshmemError>
    where
        A: FnMut() -> Option<u64>,
        Z: FnMut(u64),
        C: FnMut(u64, usize, &[u8]),
    {
        let region_size = self.region.size();
        if region_size == 0 || offset >= region_size {
            return Err(AshmemError::InvalidRange);
        }
        let total = data.len().min(region_size - offset);
        let mut done = 0usize;
        while done < total {
            let cur = offset + done;
            let pg = cur / ASHMEM_PAGE_SIZE;
            let page_off = cur % ASHMEM_PAGE_SIZE;
            let chunk = (total - done).min(ASHMEM_PAGE_SIZE - page_off);
            let pa = match self.ensure_page(pg, &mut alloc_frame, &mut zero_pa) {
                Ok(pa) => pa,
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            };
            copy_to_pa(pa, page_off, &data[done..done + chunk]);
            done += chunk;
        }
        Ok(total)
    }
}

#[cfg(feature = "alloc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LruEntry {
    seq: u64,
    entry_id: usize,
    pgstart: usize,
    pgend: usize,
}

/// Heap-backed runtime table for `/dev/ashmem` instances with global LRU unpinned shrinker.
///
/// Lock order: `mm/VMA -> per-region -> global LRU`; shrinker must `try_lock`.
#[cfg(feature = "alloc")]
pub struct AshmemRuntimeTable {
    slots: Vec<Option<AshmemEntry>>,
    lru: Vec<LruEntry>,
    next_lru_seq: u64,
}

#[cfg(feature = "alloc")]
impl AshmemRuntimeTable {
    /// Creates an empty runtime table with capacity for `max_entries` open regions.
    pub fn new(max_entries: usize) -> Self {
        let mut slots = Vec::with_capacity(max_entries);
        for _ in 0..max_entries {
            slots.push(None);
        }
        Self {
            slots,
            lru: Vec::new(),
            next_lru_seq: 1,
        }
    }

    /// Returns the maximum number of concurrent regions this table can hold.
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Returns the number of currently active region entries.
    pub fn open_count(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Allocates a new region slot with `refs = 1` and returns its index handle.
    pub fn create(&mut self) -> Result<usize, AshmemError> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(AshmemEntry::new());
                return Ok(i);
            }
        }
        Err(AshmemError::TableFull)
    }

    /// Increments the file-descriptor reference count for region `id`.
    pub fn inc_ref(&mut self, id: usize) {
        if let Some(Some(entry)) = self.slots.get_mut(id) {
            entry.refs = entry.refs.saturating_add(1);
        }
    }

    /// Decrements the reference count for `id`, removing the slot if it hits zero.
    ///
    /// Returns `true` when the final reference was dropped and the slot was removed.
    pub fn close(&mut self, id: usize) -> bool {
        let drop_slot = if let Some(Some(entry)) = self.slots.get_mut(id) {
            entry.refs = entry.refs.saturating_sub(1);
            entry.refs == 0
        } else {
            false
        };
        if drop_slot {
            self.slots[id] = None;
            self.lru.retain(|e| e.entry_id != id);
            true
        } else {
            false
        }
    }

    /// Decrements the reference count for `id`, releasing all physical pages via `free_frame`
    /// when the final reference is dropped.
    ///
    /// Returns `true` when the final reference was dropped and the slot was removed.
    pub fn close_with<F: FnMut(u64) -> bool>(&mut self, id: usize, free_frame: F) -> bool {
        let drop_slot = if let Some(Some(entry)) = self.slots.get_mut(id) {
            entry.refs = entry.refs.saturating_sub(1);
            entry.refs == 0
        } else {
            false
        };
        if drop_slot {
            if let Some(mut entry) = self.slots[id].take() {
                let _ = entry.release_all_pages(free_frame);
            }
            self.lru.retain(|e| e.entry_id != id);
            true
        } else {
            false
        }
    }

    /// Returns a shared reference to entry `id`, if open.
    pub fn get(&self, id: usize) -> Option<&AshmemEntry> {
        self.slots.get(id).and_then(|s| s.as_ref())
    }

    /// Returns a mutable reference to entry `id`, if open.
    pub fn get_mut(&mut self, id: usize) -> Option<&mut AshmemEntry> {
        self.slots.get_mut(id).and_then(|s| s.as_mut())
    }

    fn alloc_lru_seq(&mut self) -> u64 {
        let seq = self.next_lru_seq;
        self.next_lru_seq = self.next_lru_seq.wrapping_add(1).max(1);
        seq
    }

    /// Unpins `pin` on region `id` and records the resulting unpinned range at the global LRU tail.
    pub fn unpin(&mut self, id: usize, pin: AshmemPin) -> Result<i32, AshmemError> {
        let (res, pg_range) = {
            let entry = self.get_mut(id).ok_or(AshmemError::NotFound)?;
            let (start, end) = entry.region.resolve_range(pin)?;
            let res = entry.region.unpin(pin)?;
            let merged = entry.region.covering_unpurged_page_range(start, end);
            (res, merged)
        };
        if let Some((pgstart, pgend)) = pg_range {
            self.lru
                .retain(|e| !(e.entry_id == id && e.pgstart <= pgend && e.pgend >= pgstart));
            let seq = self.alloc_lru_seq();
            self.lru.push(LruEntry {
                seq,
                entry_id: id,
                pgstart,
                pgend,
            });
        }
        Ok(res)
    }

    /// Re-pins `pin` on region `id`, trimming/splitting global LRU entries in place to preserve age.
    pub fn pin(&mut self, id: usize, pin: AshmemPin) -> Result<i32, AshmemError> {
        let (res, pgstart, pgend) = {
            let entry = self.get_mut(id).ok_or(AshmemError::NotFound)?;
            let (start, end) = entry.region.resolve_range(pin)?;
            let res = entry.region.pin(pin)?;
            (res, start / ASHMEM_PAGE_SIZE, end / ASHMEM_PAGE_SIZE)
        };
        let mut updated = Vec::with_capacity(self.lru.len());
        for item in self.lru.drain(..) {
            if item.entry_id != id || item.pgend <= pgstart || item.pgstart >= pgend {
                updated.push(item);
            } else {
                if item.pgstart < pgstart {
                    updated.push(LruEntry {
                        seq: item.seq,
                        entry_id: id,
                        pgstart: item.pgstart,
                        pgend: pgstart,
                    });
                }
                if item.pgend > pgend {
                    updated.push(LruEntry {
                        seq: item.seq,
                        entry_id: id,
                        pgstart: pgend,
                        pgend: item.pgend,
                    });
                }
            }
        }
        self.lru = updated;
        Ok(res)
    }

    /// Queries the pin status of `pin` on region `id`.
    pub fn get_pin_status(&self, id: usize, pin: AshmemPin) -> Result<i32, AshmemError> {
        let entry = self.get(id).ok_or(AshmemError::NotFound)?;
        entry.region.get_pin_status(pin)
    }

    /// Dispatches an ioctl command on region `id`, keeping the global LRU synchronized
    /// for `ASHMEM_PIN` and `ASHMEM_UNPIN`.
    pub fn ioctl(
        &mut self,
        id: usize,
        cmd: u32,
        arg: &mut AshmemIoctlArg<'_>,
    ) -> Result<i32, AshmemError> {
        match cmd {
            ASHMEM_PIN => match arg {
                AshmemIoctlArg::Pin(pin) => self.pin(id, *pin),
                _ => Err(AshmemError::InvalidArg),
            },
            ASHMEM_UNPIN => match arg {
                AshmemIoctlArg::Pin(pin) => self.unpin(id, *pin),
                _ => Err(AshmemError::InvalidArg),
            },
            ASHMEM_PURGE_ALL_CACHES => {
                i32::try_from(self.purge_all()).map_err(|_| AshmemError::InvalidArg)
            }
            _ => {
                let entry = self.get_mut(id).ok_or(AshmemError::NotFound)?;
                entry.region.ioctl(cmd, arg)
            }
        }
    }

    /// Counts allocated physical 4 KiB pages inside unpinned, non-purged ranges across all entries.
    pub fn count_reclaimable_pages(&self) -> usize {
        let mut count = 0usize;
        for entry in self.slots.iter().flatten() {
            if entry.allocated_page_count() == 0 {
                continue;
            }
            for pg in 0..entry.pages.len() {
                if entry.page_phys(pg).is_some() && entry.region.has_unpinned_unpurged_page(pg) {
                    count += 1;
                }
            }
        }
        count
    }

    /// Evicts up to `target_pages` allocated frames from the oldest LRU unpinned ranges first.
    ///
    /// Freed pages are released via `free_frame` (only cleared when `free_frame` returns `true`)
    /// and the evicted subranges are marked purged so subsequent `ASHMEM_PIN` calls return
    /// [`ASHMEM_WAS_PURGED`] and subsequent reads/mmaps yield zeroed pages.
    pub fn shrink_unpinned<F: FnMut(u64) -> bool>(
        &mut self,
        target_pages: usize,
        mut free_frame: F,
    ) -> usize {
        if target_pages == 0 {
            return 0;
        }
        let mut reclaimed = 0usize;
        let mut free_failed = false;
        let mut idx = 0usize;

        while idx < self.lru.len() && reclaimed < target_pages && !free_failed {
            let item = self.lru[idx];
            let Some(Some(entry)) = self.slots.get_mut(item.entry_id) else {
                self.lru.remove(idx);
                continue;
            };

            let (any_still_unpinned, first_evicted, last_evicted) = evict_entry_range(
                entry,
                item.pgstart..item.pgend,
                target_pages - reclaimed,
                &mut free_frame,
                &mut reclaimed,
                &mut free_failed,
            );

            if let (Some(first), Some(last)) = (first_evicted, last_evicted) {
                let _ = entry
                    .region
                    .mark_range_purged(first * ASHMEM_PAGE_SIZE, (last + 1) * ASHMEM_PAGE_SIZE);
                if last + 1 >= item.pgend {
                    self.lru.remove(idx);
                } else {
                    self.lru[idx].pgstart = last + 1;
                    idx += 1;
                }
            } else if !any_still_unpinned {
                self.lru.remove(idx);
            } else {
                idx += 1;
            }
        }

        // Fallback pass for any unpinned ranges mutated directly via `entry.region.unpin()`.
        if reclaimed < target_pages && !free_failed {
            for slot in self.slots.iter_mut() {
                if reclaimed >= target_pages || free_failed {
                    break;
                }
                let Some(entry) = slot.as_mut() else {
                    continue;
                };
                if entry.allocated_page_count() == 0 {
                    continue;
                }
                let mut first_evicted: Option<usize> = None;
                let mut last_evicted: Option<usize> = None;
                for pg in 0..entry.pages.len() {
                    if !entry.region.has_unpinned_unpurged_page(pg) {
                        continue;
                    }
                    if let Some(pa) = entry.page_phys(pg) {
                        if free_frame(pa) {
                            let _ = entry.clear_page(pg);
                            reclaimed += 1;
                            if first_evicted.is_none() {
                                first_evicted = Some(pg);
                            }
                            last_evicted = Some(pg);
                            if reclaimed >= target_pages {
                                break;
                            }
                        } else {
                            free_failed = true;
                            break;
                        }
                    }
                }
                if let (Some(first), Some(last)) = (first_evicted, last_evicted) {
                    let _ = entry
                        .region
                        .mark_range_purged(first * ASHMEM_PAGE_SIZE, (last + 1) * ASHMEM_PAGE_SIZE);
                }
            }
        }

        reclaimed
    }

    /// Purges all unpinned pages on backed entries, freeing frames via `free_frame`.
    ///
    /// Returns the total number of physical 4 KiB frames freed.
    pub fn purge_all_with<F: FnMut(u64) -> bool>(&mut self, mut free_frame: F) -> usize {
        let mut freed = 0usize;
        for slot in self.slots.iter_mut() {
            let Some(entry) = slot.as_mut() else {
                continue;
            };
            if !entry.has_backing() {
                continue;
            }
            let ranges = entry.region.unpinned;
            let mut partial_failure = false;
            for r in ranges.into_iter().flatten() {
                if r.purged {
                    continue;
                }
                let pgstart = r.start / ASHMEM_PAGE_SIZE;
                let pgend = (r.end / ASHMEM_PAGE_SIZE).min(entry.pages.len());
                let mut first_evicted: Option<usize> = None;
                let mut last_evicted: Option<usize> = None;
                for pg in pgstart..pgend {
                    if let Some(pa) = entry.page_phys(pg) {
                        if free_frame(pa) {
                            let _ = entry.clear_page(pg);
                            freed += 1;
                            if first_evicted.is_none() {
                                first_evicted = Some(pg);
                            }
                            last_evicted = Some(pg);
                        } else {
                            partial_failure = true;
                            break;
                        }
                    }
                }
                if partial_failure {
                    if let (Some(first), Some(last)) = (first_evicted, last_evicted) {
                        let _ = entry.region.mark_range_purged(
                            first * ASHMEM_PAGE_SIZE,
                            (last + 1) * ASHMEM_PAGE_SIZE,
                        );
                    }
                    break;
                }
            }
            if !partial_failure {
                let _ = entry.region.purge_unpinned();
            }
        }
        self.lru.retain(|item| {
            let Some(Some(entry)) = self.slots.get(item.entry_id) else {
                return false;
            };
            (item.pgstart..item.pgend).any(|pg| entry.region.has_unpinned_unpurged_page(pg))
        });
        freed
    }

    /// Marks all unpinned ranges across open entries as purged without freeing physical frames.
    ///
    /// Returns the total number of ranges newly marked purged.
    pub fn purge_all(&mut self) -> usize {
        let mut total = 0usize;
        for entry in self.slots.iter_mut().flatten() {
            total += entry.region.purge_unpinned();
        }
        self.lru.clear();
        total
    }
}

#[cfg(feature = "alloc")]
fn evict_entry_range<F: FnMut(u64) -> bool>(
    entry: &mut AshmemEntry,
    range: core::ops::Range<usize>,
    limit: usize,
    free_frame: &mut F,
    reclaimed: &mut usize,
    free_failed: &mut bool,
) -> (bool, Option<usize>, Option<usize>) {
    let mut any_still_unpinned = false;
    let mut first_evicted = None;
    let mut last_evicted = None;
    let mut evicted_here = 0usize;

    for pg in range {
        if !entry.region.has_unpinned_unpurged_page(pg) {
            continue;
        }
        any_still_unpinned = true;
        if let Some(pa) = entry.page_phys(pg) {
            if free_frame(pa) {
                let _ = entry.clear_page(pg);
                *reclaimed += 1;
                evicted_here += 1;
                if first_evicted.is_none() {
                    first_evicted = Some(pg);
                }
                last_evicted = Some(pg);
                if evicted_here >= limit {
                    break;
                }
            } else {
                *free_failed = true;
                break;
            }
        }
    }

    (any_still_unpinned, first_evicted, last_evicted)
}

fn verify_ashmem_pin_ranges(r1: &mut AshmemRegion) -> bool {
    if r1.ioctl(
        ASHMEM_UNPIN,
        &mut AshmemIoctlArg::Pin(AshmemPin { offset: 0, len: 0 }),
    ) != Ok(ASHMEM_NOT_PURGED)
    {
        return false;
    }
    // Re-pin [12288..16384] -> [0..12288] stays unpinned, [12288..16384] pinned.
    if r1.ioctl(
        ASHMEM_PIN,
        &mut AshmemIoctlArg::Pin(AshmemPin {
            offset: 12288,
            len: 4096,
        }),
    ) != Ok(ASHMEM_NOT_PURGED)
    {
        return false;
    }
    if r1.get_pin_status(AshmemPin {
        offset: 0,
        len: 12288,
    }) != Ok(ASHMEM_IS_UNPINNED)
        || r1.get_pin_status(AshmemPin {
            offset: 12288,
            len: 4096,
        }) != Ok(ASHMEM_IS_PINNED)
    {
        return false;
    }
    // Middle carve-out test: unpinned [0..12288], re-pin [4096..8192] -> 2 fragments.
    if r1.pin(AshmemPin {
        offset: 4096,
        len: 4096,
    }) != Ok(ASHMEM_NOT_PURGED)
        || r1.unpinned_range_count() != 2
    {
        return false;
    }
    if r1.get_pin_status(AshmemPin {
        offset: 4096,
        len: 4096,
    }) != Ok(ASHMEM_IS_PINNED)
        || r1.get_pin_status(AshmemPin {
            offset: 0,
            len: 4096,
        }) != Ok(ASHMEM_IS_UNPINNED)
        || r1.get_pin_status(AshmemPin {
            offset: 8192,
            len: 4096,
        }) != Ok(ASHMEM_IS_UNPINNED)
    {
        return false;
    }
    // Merge test: unpinning [4096..8192] coalesces back to 1 fragment [0..12288].
    if r1.unpin(AshmemPin {
        offset: 4096,
        len: 4096,
    }) != Ok(ASHMEM_NOT_PURGED)
        || r1.unpinned_range_count() != 1
    {
        return false;
    }
    // Split again so purge count test exercises 2 (r1) + 1 (r2) = 3.
    r1.pin(AshmemPin {
        offset: 4096,
        len: 4096,
    }) == Ok(ASHMEM_NOT_PURGED)
        && r1.unpinned_range_count() == 2
}

/// Self-test verifying ashmem naming, sizing, immutability after map/backing, `prot_mask`
/// downgrade/rejection, ACK-aligned pin/unpin validation, range split/merge, backing-slice I/O,
/// ioctl dispatch, `AshmemTable`, and (with `alloc`) page-backed `AshmemRuntimeTable` + LRU shrinker.
pub fn selftest_ashmem() -> bool {
    let mut table: AshmemTable<4> = AshmemTable::new();
    let Ok(h1) = table.create() else {
        return false;
    };
    let Ok(h2) = table.create() else {
        return false;
    };
    if table.open_count() != 2 {
        return false;
    }

    let mut backing = [0u8; 16384];
    {
        let Some(r1) = table.get_mut(h1) else {
            return false;
        };
        if r1.ioctl(ASHMEM_SET_NAME, &mut AshmemIoctlArg::Name(b"binder_test")) != Ok(0) {
            return false;
        }
        let mut name_buf = [0u8; ASHMEM_NAME_LEN];
        if r1.ioctl(ASHMEM_GET_NAME, &mut AshmemIoctlArg::NameOut(&mut name_buf)) != Ok(0) {
            return false;
        }
        if &name_buf[..11] != b"binder_test" {
            return false;
        }
        if r1.ioctl(ASHMEM_SET_SIZE, &mut AshmemIoctlArg::Size(16384)) != Ok(0) {
            return false;
        }
        if r1.ioctl(ASHMEM_GET_SIZE, &mut AshmemIoctlArg::None) != Ok(16384) {
            return false;
        }
        // Double set_size must fail.
        if r1.set_size(4096) != Err(AshmemError::AlreadySized) {
            return false;
        }
        // Prot mask downgrade allowed (7 -> 3), escalation rejected (3 -> 7).
        if r1.ioctl(ASHMEM_SET_PROT_MASK, &mut AshmemIoctlArg::ProtMask(3)) != Ok(0) {
            return false;
        }
        if r1.ioctl(ASHMEM_GET_PROT_MASK, &mut AshmemIoctlArg::None) != Ok(3) {
            return false;
        }
        if r1.set_prot_mask(7) != Err(AshmemError::InvalidProtMask) {
            return false;
        }

        // Validation: reject unaligned offset/len, u32 overflow, and past PAGE_ALIGN(size).
        if r1.unpin(AshmemPin {
            offset: 1024,
            len: 4096,
        }) != Err(AshmemError::InvalidRange)
        {
            return false;
        }
        if r1.unpin(AshmemPin {
            offset: 0,
            len: 1024,
        }) != Err(AshmemError::InvalidRange)
        {
            return false;
        }
        if r1.unpin(AshmemPin {
            offset: 0xffff_f000,
            len: 0x2000,
        }) != Err(AshmemError::InvalidRange)
        {
            return false;
        }
        if r1.unpin(AshmemPin {
            offset: 0,
            len: 20480,
        }) != Err(AshmemError::InvalidRange)
        {
            return false;
        }

        // len == 0 means from offset through PAGE_ALIGN(size).
        if !verify_ashmem_pin_ranges(r1) {
            return false;
        }

        // Immutability once mapped: set_name and set_size must return InvalidArg.
        r1.inc_map();
        if !r1.is_mapped()
            || r1.set_name(b"renamed") != Err(AshmemError::InvalidArg)
            || r1.set_size(4096) != Err(AshmemError::InvalidArg)
        {
            return false;
        }
        r1.dec_map();
        // Still backed even after unmap, so set_name/set_size stay rejected.
        if r1.is_mapped()
            || !r1.has_backing()
            || r1.set_name(b"renamed") != Err(AshmemError::InvalidArg)
            || r1.set_size(4096) != Err(AshmemError::InvalidArg)
        {
            return false;
        }

        // Backing slice read/write verification.
        // SAFETY: `backing` outlives this block, is not accessed directly until after
        // `detach_backing_slice()`, and `r1` is exclusively borrowed here.
        unsafe { r1.attach_backing_slice(&mut backing) };
        if r1.write(16, b"RUSNUX") != Ok(6) {
            return false;
        }
        let mut out = [0u8; 6];
        if r1.read(16, &mut out) != Ok(6) || &out != b"RUSNUX" {
            return false;
        }
        r1.detach_backing_slice();
    }

    // Second region with non-page-multiple size (5000 -> aligned 8192); unpin len=0 covers all.
    {
        let Some(r2) = table.get_mut(h2) else {
            return false;
        };
        if r2.set_size(5000).is_err() || r2.page_aligned_size() != 8192 {
            return false;
        }
        if r2.unpin(AshmemPin { offset: 0, len: 0 }) != Ok(ASHMEM_NOT_PURGED) {
            return false;
        }
    }
    if table.purge_all_caches() != 3 {
        return false;
    }

    // Re-pinning purged range must report ASHMEM_WAS_PURGED.
    {
        let Some(r1) = table.get_mut(h1) else {
            return false;
        };
        if r1.pin(AshmemPin {
            offset: 0,
            len: 4096,
        }) != Ok(ASHMEM_WAS_PURGED)
        {
            return false;
        }
    }

    let closed = table.close(h1) && table.close(h2) && table.open_count() == 0;
    #[cfg(feature = "alloc")]
    {
        closed && selftest_ashmem_runtime_table()
    }
    #[cfg(not(feature = "alloc"))]
    {
        closed
    }
}

#[cfg(feature = "alloc")]
fn selftest_ashmem_runtime_table() -> bool {
    const NUM_FRAMES: usize = 4;
    const BASE_PA: u64 = 0x10_0000;
    let mem = core::cell::RefCell::new(alloc::vec![[0x5au8; ASHMEM_PAGE_SIZE]; NUM_FRAMES]);
    let mut used = [false; NUM_FRAMES];

    let alloc_frame = |used_ref: &mut [bool; NUM_FRAMES]| -> Option<u64> {
        for (i, slot) in used_ref.iter_mut().enumerate() {
            if !*slot {
                *slot = true;
                return Some(BASE_PA + (i * ASHMEM_PAGE_SIZE) as u64);
            }
        }
        None
    };

    let mut rt = AshmemRuntimeTable::new(4);
    let Ok(id1) = rt.create() else {
        return false;
    };
    let Ok(id2) = rt.create() else {
        return false;
    };

    {
        let Some(e1) = rt.get_mut(id1) else {
            return false;
        };
        if e1.region.set_size(8192).is_err() {
            return false;
        }
        // Write across page 0 -> page 1 boundary.
        let payload = [0xabu8; 16];
        let written = e1.write_at(
            4088,
            &payload,
            || alloc_frame(&mut used),
            |pa| {
                let idx = ((pa - BASE_PA) as usize) / ASHMEM_PAGE_SIZE;
                mem.borrow_mut()[idx].fill(0);
            },
            |pa, off, src| {
                let idx = ((pa - BASE_PA) as usize) / ASHMEM_PAGE_SIZE;
                mem.borrow_mut()[idx][off..off + src.len()].copy_from_slice(src);
            },
        );
        if written != Ok(16) || e1.allocated_page_count() != 2 {
            return false;
        }
        // Backing now exists -> set_name/set_size rejected.
        if e1.region.set_name(b"late") != Err(AshmemError::InvalidArg)
            || e1.region.set_size(4096) != Err(AshmemError::InvalidArg)
        {
            return false;
        }
        let mut readback = [0u8; 16];
        let read = e1.read_at(4088, &mut readback, |pa, off, dst| {
            let idx = ((pa - BASE_PA) as usize) / ASHMEM_PAGE_SIZE;
            dst.copy_from_slice(&mem.borrow()[idx][off..off + dst.len()]);
        });
        if read != Ok(16) || readback != payload {
            return false;
        }
    }

    {
        let Some(e2) = rt.get_mut(id2) else {
            return false;
        };
        if e2.region.set_size(4096).is_err() {
            return false;
        }
        let pa = e2.ensure_page(
            0,
            || alloc_frame(&mut used),
            |pa| {
                let idx = ((pa - BASE_PA) as usize) / ASHMEM_PAGE_SIZE;
                mem.borrow_mut()[idx].fill(0);
            },
        );
        if pa.is_err() || e2.allocated_page_count() != 1 {
            return false;
        }
    }

    // Unpin id1[0..4096] (oldest LRU), then id2[0..4096] (newer LRU).
    if rt.unpin(
        id1,
        AshmemPin {
            offset: 0,
            len: 4096,
        },
    ) != Ok(ASHMEM_NOT_PURGED)
        || rt.unpin(
            id2,
            AshmemPin {
                offset: 0,
                len: 4096,
            },
        ) != Ok(ASHMEM_NOT_PURGED)
    {
        return false;
    }
    if rt.count_reclaimable_pages() != 2 {
        return false;
    }

    // Shrinking 1 page must evict id1 page 0 first (oldest LRU) and free its frame.
    let freed = rt.shrink_unpinned(1, |pa| {
        let idx = ((pa - BASE_PA) as usize) / ASHMEM_PAGE_SIZE;
        used[idx] = false;
        true
    });
    if freed != 1 || rt.count_reclaimable_pages() != 1 {
        return false;
    }
    if rt.get(id1).and_then(|e| e.page_phys(0)).is_some()
        || rt.get(id1).and_then(|e| e.page_phys(1)).is_none()
        || rt.get(id2).and_then(|e| e.page_phys(0)).is_none()
    {
        return false;
    }

    // Purged page reads back as zeros; re-pinning returns ASHMEM_WAS_PURGED.
    {
        let Some(e1) = rt.get(id1) else {
            return false;
        };
        let mut z = [0xffu8; 8];
        if e1.read_at(4088, &mut z, |pa, off, dst| {
            let idx = ((pa - BASE_PA) as usize) / ASHMEM_PAGE_SIZE;
            dst.copy_from_slice(&mem.borrow()[idx][off..off + dst.len()]);
        }) != Ok(8)
            || z != [0u8; 8]
        {
            return false;
        }
    }
    if rt.pin(
        id1,
        AshmemPin {
            offset: 0,
            len: 4096,
        },
    ) != Ok(ASHMEM_WAS_PURGED)
    {
        return false;
    }
    if rt.pin(
        id2,
        AshmemPin {
            offset: 0,
            len: 4096,
        },
    ) != Ok(ASHMEM_NOT_PURGED)
    {
        return false;
    }

    // Unpin both remaining allocated pages and purge globally.
    if rt.unpin(
        id1,
        AshmemPin {
            offset: 4096,
            len: 4096,
        },
    ) != Ok(ASHMEM_NOT_PURGED)
        || rt.unpin(
            id2,
            AshmemPin {
                offset: 0,
                len: 4096,
            },
        ) != Ok(ASHMEM_NOT_PURGED)
    {
        return false;
    }
    let purged = rt.purge_all_with(|pa| {
        let idx = ((pa - BASE_PA) as usize) / ASHMEM_PAGE_SIZE;
        used[idx] = false;
        true
    });
    if purged != 2 || rt.count_reclaimable_pages() != 0 || used.iter().any(|&u| u) {
        return false;
    }

    let c1 = rt.close_with(id1, |pa| {
        let idx = ((pa - BASE_PA) as usize) / ASHMEM_PAGE_SIZE;
        used[idx] = false;
        true
    });
    let c2 = rt.close_with(id2, |pa| {
        let idx = ((pa - BASE_PA) as usize) / ASHMEM_PAGE_SIZE;
        used[idx] = false;
        true
    });
    c1 && c2 && rt.open_count() == 0
}

/// Maximum number of concurrent `/dev/ashmem` instances per runtime.
pub const MAX_ASHMEM: usize = 8;
/// Maximum byte size permitted for an in-kernel ashmem backing buffer.
pub const MAX_ASHMEM_BACKING_SIZE: usize = 64 * 1024;
/// Character device number of `/dev/ashmem` (misc major 10, minor 4).
pub const ASHMEM_CHAR_RDEV: u64 = rusnux_linux::char_dev::mkdev(10, 4);

/// File operations and global region state for `/dev/ashmem`.
#[cfg(feature = "alloc")]
pub mod ashmem_file {
    use super::*;

    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use rusnux_lib::global::Global;
    use rusnux_linux::char_dev::DeviceContext;
    use rusnux_linux::fs::{self, File, FileOperations, MmapRequest};
    use rusnux_linux::{uaccess, uio};
    use rusnux_mm::pmm::{pmm_alloc_frame_reclaim, pmm_free_frame};
    use rusnux_mm::vmm::{VmArea, VmKind, VmProt};
    use rusnux_mm::{align_up, PAGE_SIZE};
    use rusnux_security::selinux::hooks::{self, MacHost};
    use rusnux_uapi::errno::Errno;
    use rusnux_uapi::types::{MmapProt, Stat};

    /// Maps an [`AshmemError`] to its Linux `errno`.
    pub fn ashmem_to_errno(err: AshmemError) -> Errno {
        match err {
            AshmemError::UnsupportedIoctl => Errno::ENOTTY,
            AshmemError::TableFull => Errno::EMFILE,
            AshmemError::RangeTableFull | AshmemError::NoMemory => Errno::ENOMEM,
            AshmemError::NotFound => Errno::EBADF,
            AshmemError::AlreadySized
            | AshmemError::NotSized
            | AshmemError::InvalidRange
            | AshmemError::InvalidProtMask
            | AshmemError::InvalidArg
            | AshmemError::NameTooLong
            | AshmemError::NoBacking => Errno::EINVAL,
        }
    }

    /// Global `/dev/ashmem` runtime region table.
    pub static ASHMEM: Global<AshmemRuntimeTable> =
        Global::new(|| AshmemRuntimeTable::new(MAX_ASHMEM));

    /// An open `/dev/ashmem` region descriptor.
    pub struct AshmemFile {
        /// Index into the kernel's [`AshmemRuntimeTable`].
        pub id: usize,
    }

    /// `/dev/ashmem` gives every open its own region.
    pub fn open_ashmem<C: DeviceContext<VmArea = VmArea> + MacHost>(
        cx: &mut C,
        fd_flags: i32,
        status_flags: i32,
    ) -> Result<usize, Errno> {
        let id = ASHMEM.lock().create().map_err(ashmem_to_errno)?;
        let file = Arc::new(File::new(Box::new(AshmemFile { id }), None, status_flags));
        cx.fd_install(file, fd_flags)
            .and_then(|fd| usize::try_from(fd).map_err(|_| Errno::EBADF))
    }

    impl<C: DeviceContext<VmArea = VmArea> + MacHost> FileOperations<C> for AshmemFile {
        fn read(
            &self,
            file: &File<C>,
            cx: &mut C,
            buf: usize,
            count: usize,
        ) -> Result<usize, Errno> {
            uio::read_to_user(buf, count, false, |chunk| self.read_iter(file, cx, chunk))
        }

        fn write(
            &self,
            file: &File<C>,
            cx: &mut C,
            buf: usize,
            count: usize,
        ) -> Result<usize, Errno> {
            uio::write_from_user(buf, count, |chunk| self.write_iter(file, cx, chunk))
        }

        fn read_iter(&self, file: &File<C>, cx: &mut C, out: &mut [u8]) -> Result<usize, Errno> {
            let off = file.pos() as usize;
            let ashmem = ASHMEM.lock();
            let entry = ashmem.get(self.id).ok_or(Errno::EBADF)?;
            let n = entry
                .read_at(off, out, |pa, o, dst| cx.copy_from_phys_page(pa, o, dst))
                .map_err(ashmem_to_errno)?;
            file.advance(n);
            Ok(n)
        }

        fn write_iter(&self, file: &File<C>, cx: &mut C, data: &[u8]) -> Result<usize, Errno> {
            let off = file.pos() as usize;
            let cap_limit = MAX_ASHMEM_BACKING_SIZE;
            let mut ashmem = ASHMEM.lock();
            let entry = ashmem.get_mut(self.id).ok_or(Errno::EBADF)?;
            let region_size = entry.region.size();
            if region_size == 0 || off >= region_size {
                return Err(Errno::EINVAL);
            }
            let cap = region_size.min(cap_limit);
            if off >= cap {
                return Err(Errno::ENOSPC);
            }
            let max_n = data.len().min(cap - off);
            let n = entry
                .write_at(
                    off,
                    &data[..max_n],
                    pmm_alloc_frame_reclaim,
                    |pa| cx.zero_phys_page(pa),
                    |pa, o, src| cx.copy_to_phys_page(pa, o, src),
                )
                .map_err(ashmem_to_errno)?;
            file.advance(n);
            Ok(n)
        }

        fn llseek(
            &self,
            file: &File<C>,
            _cx: &mut C,
            offset: isize,
            whence: i32,
        ) -> Result<usize, Errno> {
            fs::generic_file_llseek(file, offset, whence, || {
                let size = ASHMEM
                    .lock()
                    .get(self.id)
                    .ok_or(Errno::EBADF)?
                    .region
                    .size();
                isize::try_from(size).map_err(|_| Errno::EOVERFLOW)
            })
        }

        fn unlocked_ioctl(
            &self,
            _file: &File<C>,
            cx: &mut C,
            cmd: u32,
            arg: usize,
        ) -> Result<usize, Errno> {
            let id = self.id;
            let table = &ASHMEM;
            match cmd {
                ASHMEM_PURGE_ALL_CACHES => {
                    if cx.euid() != 0 {
                        return Err(Errno::EPERM);
                    }
                    Ok(table.lock().purge_all_with(pmm_free_frame))
                }
                ASHMEM_SET_NAME => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let mut buf = [0u8; ASHMEM_NAME_LEN];
                    let len = uaccess::copy_cstr_bytes_from_user(arg, &mut buf)?;
                    table
                        .lock()
                        .ioctl(id, cmd, &mut AshmemIoctlArg::Name(&buf[..len]))
                        .map_err(ashmem_to_errno)
                        .and_then(|v| usize::try_from(v).map_err(|_| Errno::EOVERFLOW))
                }
                ASHMEM_GET_NAME => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let mut buf = [0u8; ASHMEM_NAME_LEN];
                    let ret = table
                        .lock()
                        .ioctl(id, cmd, &mut AshmemIoctlArg::NameOut(&mut buf))
                        .map_err(ashmem_to_errno)?;
                    uaccess::copy_to_user(arg, &buf)?;
                    usize::try_from(ret).map_err(|_| Errno::EOVERFLOW)
                }
                ASHMEM_SET_SIZE => {
                    // Android passes size by value in `arg`, not as a pointer.
                    table
                        .lock()
                        .ioctl(id, cmd, &mut AshmemIoctlArg::Size(arg))
                        .map_err(ashmem_to_errno)
                        .and_then(|v| usize::try_from(v).map_err(|_| Errno::EOVERFLOW))
                }
                ASHMEM_GET_SIZE => table
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::None)
                    .map_err(ashmem_to_errno)
                    .and_then(|v| usize::try_from(v).map_err(|_| Errno::EOVERFLOW)),
                ASHMEM_SET_PROT_MASK => {
                    // Android passes protection mask by value in `arg`, not as a pointer.
                    table
                        .lock()
                        .ioctl(id, cmd, &mut AshmemIoctlArg::ProtMask(arg))
                        .map_err(ashmem_to_errno)
                        .and_then(|v| usize::try_from(v).map_err(|_| Errno::EOVERFLOW))
                }
                ASHMEM_GET_PROT_MASK => table
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::None)
                    .map_err(ashmem_to_errno)
                    .and_then(|v| usize::try_from(v).map_err(|_| Errno::EOVERFLOW)),
                ASHMEM_PIN | ASHMEM_UNPIN | ASHMEM_GET_PIN_STATUS => {
                    let pin = if arg == 0 {
                        if cmd == ASHMEM_GET_PIN_STATUS {
                            AshmemPin { offset: 0, len: 0 }
                        } else {
                            return Err(Errno::EFAULT);
                        }
                    } else {
                        let mut bytes = [0u8; 8];
                        uaccess::copy_from_user(arg, &mut bytes)?;
                        let [a, b, c, d, e, f, g, h] = bytes;
                        AshmemPin {
                            offset: u32::from_ne_bytes([a, b, c, d]),
                            len: u32::from_ne_bytes([e, f, g, h]),
                        }
                    };
                    table
                        .lock()
                        .ioctl(id, cmd, &mut AshmemIoctlArg::Pin(pin))
                        .map_err(ashmem_to_errno)
                        .and_then(|v| usize::try_from(v).map_err(|_| Errno::EOVERFLOW))
                }
                _ => Err(Errno::ENOTTY),
            }
        }

        fn mmap(
            &self,
            _file: &File<C>,
            cx: &mut C,
            request: &MmapRequest<C::PageFlags>,
            vma: &mut VmArea,
        ) -> Result<(), Errno> {
            let page_size = PAGE_SIZE as usize;
            let num_pages = (request.len as usize) / page_size;
            let mut ashmem = ASHMEM.lock();
            let entry = ashmem.get_mut(self.id).ok_or(Errno::EBADF)?;
            let region_size = entry.region.size();
            if region_size == 0 {
                return Err(Errno::EINVAL);
            }
            let page_aligned_size = align_up(region_size as u64, PAGE_SIZE);
            let file_end = (request.offset as u64)
                .checked_add(request.len)
                .ok_or(Errno::EINVAL)?;
            if file_end > page_aligned_size {
                return Err(Errno::EINVAL);
            }
            let prot_mask = entry.region.prot_mask() as u32;
            let req_rwx = request.prot & (MmapProt::READ | MmapProt::WRITE | MmapProt::EXEC);
            if (req_rwx & !prot_mask) != 0 {
                return Err(Errno::EACCES);
            }
            let start_page = request.offset / page_size;
            for p in 0..num_pages {
                let page_va = (request.va as usize) + p * page_size;
                let page_idx = start_page + p;
                let shared_pa = entry
                    .ensure_page(page_idx, pmm_alloc_frame_reclaim, |pa| {
                        cx.zero_phys_page(pa)
                    })
                    .map_err(ashmem_to_errno)? as usize;
                cx.map_shared_page(page_va, shared_pa, &request.flags)?;
            }
            entry.inc_map();
            cx.finish_shared_map(request.prot & MmapProt::EXEC != 0);

            if (prot_mask & MmapProt::READ) != 0 {
                vma.prot = vma.prot.union(VmProt::MAY_READ);
            }
            if (prot_mask & MmapProt::WRITE) != 0 {
                vma.prot = vma.prot.union(VmProt::MAY_WRITE);
            }
            if (prot_mask & MmapProt::EXEC) != 0 {
                vma.prot = vma.prot.union(VmProt::MAY_EXEC);
            }
            vma.kind = VmKind::SharedMem;
            vma.ashmem_id = Some(self.id);
            vma.prot_mask = prot_mask;
            let label = b"/dev/ashmem";
            vma.name.fill(0);
            vma.name[..label.len()].copy_from_slice(label);
            vma.name_len = label.len();
            Ok(())
        }

        fn getattr(
            &self,
            _file: &File<C>,
            _cx: &mut C,
            _fd: i32,
            stat: &mut Stat,
        ) -> Result<(), Errno> {
            stat.st_ino = 6000 + self.id as u64;
            stat.st_mode = 0o020_666; // S_IFCHR | 0666
            stat.st_rdev = ASHMEM_CHAR_RDEV;
            let size = ASHMEM
                .lock()
                .get(self.id)
                .ok_or(Errno::EBADF)?
                .region
                .size();
            stat.st_size = i64::try_from(size).map_err(|_| Errno::EOVERFLOW)?;
            Ok(())
        }

        fn security(
            &self,
            _file: &File<C>,
            cx: &mut C,
        ) -> Result<Option<(u32, &'static str)>, Errno> {
            hooks::path_security(cx, "/dev/ashmem", false)
        }

        fn release(&self, _file: &File<C>, _cx: &mut C, _put: &mut Vec<Arc<File<C>>>) {
            let _ = ASHMEM.lock().close_with(self.id, pmm_free_frame);
        }
    }
}
