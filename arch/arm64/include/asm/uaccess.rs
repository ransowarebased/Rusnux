//! EL0 user-pointer validation and bounce-buffered copy helpers.
//!
//! When executing in EL0 syscall context (`usermode::is_user_mode_active()`),
//! every target address range is checked for non-null, overflow safety, VA39
//! canonical user bounds (`< 1 << 39`), and per-page EL0 read/write mapping
//! permissions via hardware `AT S1E0R` / `AT S1E0W` lookups before access.
//!
//! When invoked from EL1 self-tests (`!is_user_mode_active()`), null and
//! overflow checks are still enforced, while hardware EL0 page-table checks
//! are skipped so tests may pass EL1 stack, static, or heap buffers.

use crate::KernelSyscallRuntime;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use rusnux_arch_aarch64::mmu::PAGE_SIZE;
use rusnux_arch_aarch64::{sysregs, usermode};
use rusnux_linux_compat::errno::Errno;

/// Exclusive upper bound of the AArch64 `VA_BITS = 39` user address space
/// (matches [`crate::mm::vmm::AddressSpace::new_va39`]).
pub(super) const USER_VA_LIMIT: usize = 1usize << 39;

/// Validates that `[addr, addr + len)` does not wrap, is non-null when
/// `len > 0`, and (while EL0 mode is active) lies within `USER_VA_LIMIT` with
/// every spanned 4 KiB page accessible for EL0 read (`write = false`) or EL0
/// write (`write = true`).
pub(super) fn validate_user_range(addr: usize, len: usize, write: bool) -> Result<(), Errno> {
    if len == 0 {
        return Ok(());
    }
    if addr == 0 {
        return Err(Errno::EFAULT);
    }
    let end = addr.checked_add(len).ok_or(Errno::EFAULT)?;
    if !usermode::is_user_mode_active() {
        return Ok(());
    }
    if end > USER_VA_LIMIT {
        return Err(Errno::EFAULT);
    }
    let mut page = addr & !(PAGE_SIZE - 1);
    while page < end {
        let ok = if write {
            sysregs::at_s1e0w_ok(page)
        } else {
            sysregs::at_s1e0r_ok(page)
        };
        if !ok {
            return Err(Errno::EFAULT);
        }
        match page.checked_add(PAGE_SIZE) {
            Some(next) => page = next,
            None => break,
        }
    }
    Ok(())
}

/// Copies `dst.len()` bytes from user address `src` into kernel buffer `dst`.
pub(super) fn copy_from_user(src: usize, dst: &mut [u8]) -> Result<(), Errno> {
    if dst.is_empty() {
        return Ok(());
    }
    validate_user_range(src, dst.len(), false)?;
    // SAFETY: `validate_user_range` verified `src` is non-null, does not wrap,
    // and (in EL0 mode) every page in `[src, src + dst.len())` is EL0-readable.
    // `dst` is a disjoint kernel slice. In EL1 self-tests, callers supply a
    // valid readable buffer non-overlapping with `dst`.
    unsafe {
        core::ptr::copy_nonoverlapping(src as *const u8, dst.as_mut_ptr(), dst.len());
    }
    Ok(())
}

/// Copies `src.len()` bytes from kernel buffer `src` into user address `dst`.
pub(super) fn copy_to_user(dst: usize, src: &[u8]) -> Result<(), Errno> {
    if src.is_empty() {
        return Ok(());
    }
    validate_user_range(dst, src.len(), true)?;
    // SAFETY: `validate_user_range` verified `dst` is non-null, does not wrap,
    // and (in EL0 mode) every page in `[dst, dst + src.len())` is EL0-writable.
    // `src` is a disjoint kernel slice. In EL1 self-tests, callers supply a
    // valid writable buffer non-overlapping with `src`.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst as *mut u8, src.len());
    }
    Ok(())
}

/// Reads an unaligned `Copy` value of type `T` from user address `src`.
pub(super) fn read_user_val<T: Copy>(src: usize) -> Result<T, Errno> {
    validate_user_range(src, size_of::<T>(), false)?;
    // SAFETY: `validate_user_range` verified `src` is non-null, does not wrap,
    // and (in EL0 mode) every page in `[src, src + size_of::<T>())` is EL0-readable.
    // `read_unaligned` imposes no alignment requirement. In EL1 self-tests,
    // callers supply a valid readable `T`.
    Ok(unsafe { core::ptr::read_unaligned(src as *const T) })
}

/// Writes `val` (unaligned) to user address `dst`.
pub(super) fn write_user_val<T: Copy>(dst: usize, val: T) -> Result<(), Errno> {
    validate_user_range(dst, size_of::<T>(), true)?;
    // SAFETY: `validate_user_range` verified `dst` is non-null, does not wrap,
    // and (in EL0 mode) every page in `[dst, dst + size_of::<T>())` is EL0-writable.
    // `write_unaligned` imposes no alignment requirement. In EL1 self-tests,
    // callers supply valid writable storage for `T`.
    unsafe { core::ptr::write_unaligned(dst as *mut T, val) };
    Ok(())
}

/// Performs a volatile aligned `u32` read from user address `src` (for `futex`).
pub(super) fn read_user_u32_volatile(src: usize) -> Result<u32, Errno> {
    if (src & 3) != 0 {
        return Err(Errno::EINVAL);
    }
    validate_user_range(src, size_of::<u32>(), false)?;
    // SAFETY: `src` is 4-byte aligned, non-null, does not wrap, and (in EL0
    // mode) is verified EL0-readable via `AT S1E0R`.
    Ok(unsafe { core::ptr::read_volatile(src as *const u32) })
}

/// Copies up to `dst.len()` bytes of a NUL-terminated string from `src` into
/// `dst`, checking each newly entered 4 KiB page so short strings near a page
/// boundary never trigger a spurious `EFAULT`.
///
/// Returns the number of bytes copied before the NUL terminator (or `dst.len()`
/// if no terminator was encountered within `dst.len()` bytes).
pub(super) fn copy_cstr_bytes_from_user(src: usize, dst: &mut [u8]) -> Result<usize, Errno> {
    if dst.is_empty() {
        return Ok(0);
    }
    if src == 0 {
        return Err(Errno::EFAULT);
    }
    let check_el0 = usermode::is_user_mode_active();
    let mut last_checked_page: Option<usize> = None;
    for (i, slot) in dst.iter_mut().enumerate() {
        let addr = src.checked_add(i).ok_or(Errno::EFAULT)?;
        if check_el0 {
            if addr >= USER_VA_LIMIT {
                return Err(Errno::EFAULT);
            }
            let page = addr & !(PAGE_SIZE - 1);
            if last_checked_page != Some(page) {
                if !sysregs::at_s1e0r_ok(page) {
                    return Err(Errno::EFAULT);
                }
                last_checked_page = Some(page);
            }
        }
        // SAFETY: `addr` is non-null, did not wrap, and (in EL0 mode) its
        // containing 4 KiB page passed `AT S1E0R`.
        let b = unsafe { core::ptr::read_volatile(addr as *const u8) };
        if b == 0 {
            return Ok(i);
        }
        *slot = b;
    }
    Ok(dst.len())
}

/// Reads a NUL-terminated UTF-8 string of at most `max_len` bytes (excluding
/// the terminator) from user address `src`, validating each entered 4 KiB page.
pub(super) fn copy_cstr_from_user(src: usize, max_len: usize) -> Result<String, Errno> {
    if src == 0 {
        return Err(Errno::EFAULT);
    }
    let check_el0 = usermode::is_user_mode_active();
    let mut last_checked_page: Option<usize> = None;
    let mut bytes = Vec::new();
    for i in 0..max_len {
        let addr = src.checked_add(i).ok_or(Errno::EFAULT)?;
        if check_el0 {
            if addr >= USER_VA_LIMIT {
                return Err(Errno::EFAULT);
            }
            let page = addr & !(PAGE_SIZE - 1);
            if last_checked_page != Some(page) {
                if !sysregs::at_s1e0r_ok(page) {
                    return Err(Errno::EFAULT);
                }
                last_checked_page = Some(page);
            }
        }
        // SAFETY: `addr` is non-null, did not wrap, and (in EL0 mode) its
        // containing 4 KiB page passed `AT S1E0R`.
        let b = unsafe { core::ptr::read_volatile(addr as *const u8) };
        if b == 0 {
            return core::str::from_utf8(&bytes)
                .map(String::from)
                .map_err(|_| Errno::EINVAL);
        }
        bytes.push(b);
    }
    Err(Errno::ENAMETOOLONG)
}

impl KernelSyscallRuntime {
    pub(crate) fn read_cstr(&self, ptr: usize, max_len: usize) -> Result<String, Errno> {
        copy_cstr_from_user(ptr, max_len)
    }
}
