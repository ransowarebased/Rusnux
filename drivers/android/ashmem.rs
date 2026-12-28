//! Android `ashmem` (`/dev/ashmem`) ABI constants, partial-range pin/unpin state tracker,
//! ioctl dispatcher, multi-region table, and optional backing-slice read/write helpers.

use crate::ioctl::{io, ior, iow};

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
    /// Starting byte offset within the region.
    pub offset: u32,
    /// Length in bytes, or `0` to cover through the end of the region.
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

/// Errors returned by [`AshmemRegion`] and [`AshmemTable`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AshmemError {
    /// Region size or backing storage was already configured.
    AlreadySized,
    /// Operation requires the region size to be set first.
    NotSized,
    /// Size or byte range is zero, overflows, or exceeds the region bounds.
    InvalidRange,
    /// Requested protection mask attempts to add permissions not previously allowed.
    InvalidProtMask,
    /// Supplied [`AshmemIoctlArg`] variant did not match the ioctl command.
    InvalidArg,
    /// Unrecognized `/dev/ashmem` ioctl command number.
    UnsupportedIoctl,
    /// Region name exceeds [`ASHMEM_NAME_LEN`] - 1 bytes before NUL termination.
    NameTooLong,
    /// Fixed-capacity unpinned range tracker is full.
    RangeTableFull,
    /// No backing slice is attached for direct read/write access.
    NoBacking,
    /// [`AshmemTable`] has no free region slots.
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

/// Metadata, partial-range pin/unpin tracker, and backing descriptor for one `/dev/ashmem` fd.
pub struct AshmemRegion {
    name: [u8; ASHMEM_NAME_LEN],
    name_len: usize,
    size: usize,
    prot_mask: usize,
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
            backing_phys: None,
            backing_ptr: None,
            backing_len: 0,
            unpinned: [None; MAX_UNPINNED_RANGES],
        }
    }

    /// Sets the region name up to the first NUL byte or end of `bytes`.
    pub fn set_name(&mut self, bytes: &[u8]) -> Result<(), AshmemError> {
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

    /// Sets the region size in bytes; fails if already sized or backing storage is attached.
    pub fn set_size(&mut self, size: usize) -> Result<(), AshmemError> {
        if self.size != 0 || self.backing_phys.is_some() || self.backing_ptr.is_some() {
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

    /// Records the physical base address of external backing memory for this region.
    pub fn attach_backing(&mut self, phys_addr: u64) {
        self.backing_phys = Some(phys_addr);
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
        let start = pin.offset as usize;
        let len = if pin.len == 0 {
            self.size.saturating_sub(start)
        } else {
            pin.len as usize
        };
        let end = start.checked_add(len).ok_or(AshmemError::InvalidRange)?;
        if end > self.size || start >= end {
            return Err(AshmemError::InvalidRange);
        }
        Ok((start, end))
    }

    /// Inserts an unpinned range, coalescing overlapping/adjacent ranges with matching `purged` state.
    pub fn unpin(&mut self, pin: AshmemPin) -> Result<i32, AshmemError> {
        let (mut new_start, mut new_end) = self.resolve_range(pin)?;
        let mut any_purged = false;

        // First coalesce with any overlapping/adjacent unpinned ranges (or absorb purged status).
        loop {
            let mut merged = false;
            for slot in &mut self.unpinned {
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
        for slot in &mut self.unpinned {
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

        let slot = self
            .unpinned
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(AshmemError::RangeTableFull)?;
        *slot = Some(UnpinnedRange {
            start: new_start,
            end: new_end,
            purged: any_purged,
        });

        if let Some(extra) = pending_split {
            let extra_slot = self
                .unpinned
                .iter_mut()
                .find(|r| r.is_none())
                .ok_or(AshmemError::RangeTableFull)?;
            *extra_slot = Some(extra);
        }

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
        let mut right_splits: [Option<UnpinnedRange>; MAX_UNPINNED_RANGES] =
            [None; MAX_UNPINNED_RANGES];
        let mut split_count = 0usize;

        for slot in &mut self.unpinned {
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
            let free = self
                .unpinned
                .iter_mut()
                .find(|s| s.is_none())
                .ok_or(AshmemError::RangeTableFull)?;
            *free = Some(extra);
        }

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
            ASHMEM_GET_SIZE => Ok(self.size() as i32),
            ASHMEM_SET_PROT_MASK => match arg {
                AshmemIoctlArg::ProtMask(mask) => {
                    self.set_prot_mask(*mask)?;
                    Ok(0)
                }
                _ => Err(AshmemError::InvalidArg),
            },
            ASHMEM_GET_PROT_MASK => Ok(self.prot_mask() as i32),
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
            ASHMEM_PURGE_ALL_CACHES => Ok(self.purge_unpinned() as i32),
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

/// Self-test verifying ashmem naming, sizing, prot_mask downgrade, partial unpin/re-pin
/// splitting, cache purge status, backing-slice I/O, ioctl dispatch, and `AshmemTable`.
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

    let mut backing = [0u8; 8192];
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
        if r1.ioctl(ASHMEM_SET_SIZE, &mut AshmemIoctlArg::Size(8192)) != Ok(0) {
            return false;
        }
        if r1.ioctl(ASHMEM_GET_SIZE, &mut AshmemIoctlArg::None) != Ok(8192) {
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

        // Unpin [0..8192], re-pin [4096..8192] -> [0..4096] stays unpinned, [4096..8192] pinned.
        if r1.ioctl(
            ASHMEM_UNPIN,
            &mut AshmemIoctlArg::Pin(AshmemPin { offset: 0, len: 8192 }),
        ) != Ok(ASHMEM_NOT_PURGED)
        {
            return false;
        }
        if r1.ioctl(
            ASHMEM_PIN,
            &mut AshmemIoctlArg::Pin(AshmemPin {
                offset: 4096,
                len: 4096,
            }),
        ) != Ok(ASHMEM_NOT_PURGED)
        {
            return false;
        }
        if r1.get_pin_status(AshmemPin { offset: 0, len: 4096 }) != Ok(ASHMEM_IS_UNPINNED) {
            return false;
        }
        if r1.get_pin_status(AshmemPin {
            offset: 4096,
            len: 4096,
        }) != Ok(ASHMEM_IS_PINNED)
        {
            return false;
        }
        // Middle carve-out test: unpin [0..4096], re-pin [1024..2048] -> 2 unpinned fragments.
        if r1.pin(AshmemPin {
            offset: 1024,
            len: 1024,
        }) != Ok(ASHMEM_NOT_PURGED)
        {
            return false;
        }
        if r1.unpinned_range_count() != 2 {
            return false;
        }
        if r1.get_pin_status(AshmemPin {
            offset: 1024,
            len: 1024,
        }) != Ok(ASHMEM_IS_PINNED)
        {
            return false;
        }
        if r1.get_pin_status(AshmemPin { offset: 0, len: 1024 }) != Ok(ASHMEM_IS_UNPINNED) {
            return false;
        }
        if r1.get_pin_status(AshmemPin {
            offset: 2048,
            len: 2048,
        }) != Ok(ASHMEM_IS_UNPINNED)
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

    // Second region unpins one range; global purge purges 2 (r1) + 1 (r2) = 3.
    {
        let Some(r2) = table.get_mut(h2) else {
            return false;
        };
        if r2.set_size(4096).is_err() {
            return false;
        }
        if r2.unpin(AshmemPin { offset: 0, len: 4096 }) != Ok(ASHMEM_NOT_PURGED) {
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
        if r1.pin(AshmemPin { offset: 0, len: 1024 }) != Ok(ASHMEM_WAS_PURGED) {
            return false;
        }
    }

    table.close(h1) && table.close(h2) && table.open_count() == 0
}
