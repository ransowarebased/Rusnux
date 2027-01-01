//! User-pointer validation and bounce-buffered copy helpers.
//!
//! In an active userspace syscall, check address ranges for non-null, overflow,
//! the architecture's user address limit, and per-page access permissions.
//!
//! Kernel self-tests still check for null and overflow and may pass kernel
//! stack, static, or heap buffers.

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use rusnux_arch::mmu::{self, PAGE_SIZE, USER_VA_LIMIT};
use rusnux_arch::usermode;

/// Errors returned by user-pointer validation and copy routines.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyError {
    /// Address is null, overflows, lies outside user space, or is inaccessible.
    Fault,
    /// Alignment or UTF-8 validation failed.
    Invalid,
    /// NUL-terminated string exceeded the requested maximum length.
    NameTooLong,
}

/// Validates that `[addr, addr + len)` does not wrap, is non-null when
/// `len > 0`, and (while user mode is active) lies within `USER_VA_LIMIT` with
/// every spanned page accessible for user read (`write = false`) or user
/// write (`write = true`).
pub fn validate_user_range(addr: usize, len: usize, write: bool) -> Result<(), CopyError> {
    if len == 0 {
        return Ok(());
    }
    if addr == 0 {
        return Err(CopyError::Fault);
    }
    let end = addr.checked_add(len).ok_or(CopyError::Fault)?;
    if !usermode::is_user_mode_active() {
        return Ok(());
    }
    if end > USER_VA_LIMIT {
        return Err(CopyError::Fault);
    }
    let mut page = addr & !(PAGE_SIZE - 1);
    while page < end {
        if !mmu::user_page_ok(page, write) {
            return Err(CopyError::Fault);
        }
        match page.checked_add(PAGE_SIZE) {
            Some(next) => page = next,
            None => break,
        }
    }
    Ok(())
}

/// Copies `dst.len()` bytes from user address `src` into kernel buffer `dst`.
pub fn copy_from_user(src: usize, dst: &mut [u8]) -> Result<(), CopyError> {
    if dst.is_empty() {
        return Ok(());
    }
    validate_user_range(src, dst.len(), false)?;
    // SAFETY: `validate_user_range` verified `src` is non-null, does not wrap,
    // and (in user mode) every page in `[src, src + dst.len())` is user-readable.
    // `dst` is a disjoint kernel slice. In kernel self-tests, callers supply a
    // valid readable buffer non-overlapping with `dst`.
    unsafe {
        core::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), dst.len());
    }
    Ok(())
}

/// Copies `src.len()` bytes from kernel buffer `src` into user address `dst`.
pub fn copy_to_user(dst: usize, src: &[u8]) -> Result<(), CopyError> {
    if src.is_empty() {
        return Ok(());
    }
    validate_user_range(dst, src.len(), true)?;
    // SAFETY: `validate_user_range` verified `dst` is non-null, does not wrap,
    // and (in user mode) every page in `[dst, dst + src.len())` is user-writable.
    // `src` is a disjoint kernel slice. In kernel self-tests, callers supply a
    // valid writable buffer non-overlapping with `src`.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len());
    }
    Ok(())
}

/// Zeroes `len` bytes at user address `dst`.
pub fn clear_user(dst: usize, len: usize) -> Result<(), CopyError> {
    if len == 0 {
        return Ok(());
    }
    validate_user_range(dst, len, true)?;
    // SAFETY: `validate_user_range` verified `dst` is non-null, does not wrap,
    // and (in user mode) every page in `[dst, dst + len)` is user-writable.
    // In kernel self-tests, callers supply a valid writable buffer.
    unsafe { core::ptr::write_bytes(dst as *mut u8, 0, len) };
    Ok(())
}

/// Reads an unaligned `Copy` value of type `T` from user address `src`.
pub fn read_user_val<T: Copy>(src: usize) -> Result<T, CopyError> {
    validate_user_range(src, size_of::<T>(), false)?;
    // SAFETY: `validate_user_range` verified `src` is non-null, does not wrap,
    // and (in user mode) every page in `[src, src + size_of::<T>())` is user-readable.
    // `read_unaligned` imposes no alignment requirement. In kernel self-tests,
    // callers supply a valid readable `T`.
    Ok(unsafe { core::ptr::read_unaligned(src as *const T) })
}

/// Writes `val` (unaligned) to user address `dst`.
pub fn write_user_val<T: Copy>(dst: usize, val: T) -> Result<(), CopyError> {
    validate_user_range(dst, size_of::<T>(), true)?;
    // SAFETY: `validate_user_range` verified `dst` is non-null, does not wrap,
    // and (in user mode) every page in `[dst, dst + size_of::<T>())` is user-writable.
    // `write_unaligned` imposes no alignment requirement. In kernel self-tests,
    // callers supply valid writable storage for `T`.
    unsafe { core::ptr::write_unaligned(dst as *mut T, val) };
    Ok(())
}

/// Performs a volatile aligned `u32` read from user address `src` (for `futex`).
pub fn read_user_u32_volatile(src: usize) -> Result<u32, CopyError> {
    if (src & 3) != 0 {
        return Err(CopyError::Invalid);
    }
    validate_user_range(src, size_of::<u32>(), false)?;
    // SAFETY: `src` is 4-byte aligned, non-null, does not wrap, and (in user
    // mode) is verified user-readable via `mmu::user_page_ok`.
    Ok(unsafe { core::ptr::read_volatile(src as *const u32) })
}

/// Copies up to `dst.len()` bytes of a NUL-terminated string from `src` into
/// `dst`, checking each newly entered page so short strings near a page
/// boundary never trigger a spurious fault.
///
/// Returns the number of bytes copied before the NUL terminator (or `dst.len()`
/// if no terminator was encountered within `dst.len()` bytes).
pub fn copy_cstr_bytes_from_user(src: usize, dst: &mut [u8]) -> Result<usize, CopyError> {
    if dst.is_empty() {
        return Ok(0);
    }
    if src == 0 {
        return Err(CopyError::Fault);
    }
    let check_mappings = usermode::is_user_mode_active();
    let mut last_checked_page: Option<usize> = None;
    for (i, slot) in dst.iter_mut().enumerate() {
        let addr = src.checked_add(i).ok_or(CopyError::Fault)?;
        if check_mappings {
            if addr >= USER_VA_LIMIT {
                return Err(CopyError::Fault);
            }
            let page = addr & !(PAGE_SIZE - 1);
            if last_checked_page != Some(page) {
                if !mmu::user_page_ok(page, false) {
                    return Err(CopyError::Fault);
                }
                last_checked_page = Some(page);
            }
        }
        // SAFETY: `addr` is non-null, did not wrap, and (in user mode) its
        // containing page passed `mmu::user_page_ok`.
        let b = unsafe { core::ptr::read_volatile(addr as *const u8) };
        if b == 0 {
            return Ok(i);
        }
        *slot = b;
    }
    Ok(dst.len())
}

/// Reads a NUL-terminated UTF-8 string of at most `max_len` bytes (excluding
/// the terminator) from user address `src`, validating each entered page.
pub fn copy_cstr_from_user(src: usize, max_len: usize) -> Result<String, CopyError> {
    if src == 0 {
        return Err(CopyError::Fault);
    }
    let check_mappings = usermode::is_user_mode_active();
    let mut last_checked_page: Option<usize> = None;
    let mut bytes = Vec::new();
    for i in 0..max_len {
        let addr = src.checked_add(i).ok_or(CopyError::Fault)?;
        if check_mappings {
            if addr >= USER_VA_LIMIT {
                return Err(CopyError::Fault);
            }
            let page = addr & !(PAGE_SIZE - 1);
            if last_checked_page != Some(page) {
                if !mmu::user_page_ok(page, false) {
                    return Err(CopyError::Fault);
                }
                last_checked_page = Some(page);
            }
        }
        // SAFETY: `addr` is non-null, did not wrap, and (in user mode) its
        // containing page passed `mmu::user_page_ok`.
        let b = unsafe { core::ptr::read_volatile(addr as *const u8) };
        if b == 0 {
            return core::str::from_utf8(&bytes)
                .map(String::from)
                .map_err(|_| CopyError::Invalid);
        }
        bytes.push(b);
    }
    Err(CopyError::NameTooLong)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_user_zeroes_only_the_range() {
        let mut buf = [0xffu8; 8];
        let addr = buf.as_mut_ptr() as usize;
        assert_eq!(clear_user(addr + 2, 4), Ok(()));
        assert_eq!(buf, [0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff]);
        assert_eq!(clear_user(0, 0), Ok(()));
        assert_eq!(clear_user(0, 1), Err(CopyError::Fault));
        assert_eq!(clear_user(usize::MAX, 2), Err(CopyError::Fault));
    }
}
