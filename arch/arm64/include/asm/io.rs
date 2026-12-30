//! Volatile access to memory-mapped device registers.

/// Performs a volatile 8-bit MMIO read from `addr`.
///
/// # Safety
/// `addr` must be a valid, mapped MMIO address supporting 8-bit reads without
/// violating device access ordering or causing undefined behavior.
#[inline(always)]
pub unsafe fn mmio_read8(addr: usize) -> u8 {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::read_volatile(addr as *const u8) }
}

/// Performs a volatile 8-bit MMIO write of `val` to `addr`.
///
/// # Safety
/// `addr` must be a valid, mapped MMIO address supporting 8-bit writes without
/// violating device access ordering or causing undefined behavior.
#[inline(always)]
pub unsafe fn mmio_write8(addr: usize, val: u8) {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::write_volatile(addr as *mut u8, val) };
}

/// Performs a volatile 16-bit MMIO read from `addr`.
///
/// # Safety
/// `addr` must be 2-byte aligned and point to a valid, mapped MMIO register
/// supporting 16-bit reads.
#[inline(always)]
pub unsafe fn mmio_read16(addr: usize) -> u16 {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::read_volatile(addr as *const u16) }
}

/// Performs a volatile 16-bit MMIO write of `val` to `addr`.
///
/// # Safety
/// `addr` must be 2-byte aligned and point to a valid, mapped MMIO register
/// supporting 16-bit writes.
#[inline(always)]
pub unsafe fn mmio_write16(addr: usize, val: u16) {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::write_volatile(addr as *mut u16, val) };
}

/// Performs a volatile 32-bit MMIO read from `addr`.
///
/// # Safety
/// `addr` must be 4-byte aligned and point to a valid, mapped MMIO register
/// supporting 32-bit reads.
#[inline(always)]
pub unsafe fn mmio_read32(addr: usize) -> u32 {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

/// Performs a volatile 32-bit MMIO write of `val` to `addr`.
///
/// # Safety
/// `addr` must be 4-byte aligned and point to a valid, mapped MMIO register
/// supporting 32-bit writes.
#[inline(always)]
pub unsafe fn mmio_write32(addr: usize, val: u32) {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) };
}

/// Performs a volatile 64-bit MMIO read from `addr`.
///
/// # Safety
/// `addr` must be 8-byte aligned and point to a valid, mapped MMIO register
/// supporting 64-bit reads.
#[inline(always)]
pub unsafe fn mmio_read64(addr: usize) -> u64 {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::read_volatile(addr as *const u64) }
}

/// Performs a volatile 64-bit MMIO write of `val` to `addr`.
///
/// # Safety
/// `addr` must be 8-byte aligned and point to a valid, mapped MMIO register
/// supporting 64-bit writes.
#[inline(always)]
pub unsafe fn mmio_write64(addr: usize, val: u64) {
    // SAFETY: The caller provides an aligned MMIO address of the requested width.
    unsafe { core::ptr::write_volatile(addr as *mut u64, val) };
}
