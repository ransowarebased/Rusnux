//! MMIO and port I/O accessors (Linux `arch/x86/include/asm/io.h`).

pub use rusnux_asm_generic::io::{
    mmio_read16, mmio_read32, mmio_read64, mmio_read8, mmio_write16, mmio_write32, mmio_write64,
    mmio_write8,
};

/// Reads an 8-bit value from an x86 I/O port (x86-only helper).
///
/// # Safety
/// Caller must run at ring 0 and address a valid I/O port.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline(always)]
pub unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Caller guarantees ring-0 privilege and valid port number.
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") val, options(nostack, preserves_flags));
    }
    val
}

/// Writes an 8-bit value to an x86 I/O port (x86-only helper).
///
/// # Safety
/// Caller must run at ring 0 and address a valid I/O port.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline(always)]
pub unsafe fn outb(port: u16, val: u8) {
    // SAFETY: Caller guarantees ring-0 privilege and valid port number.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nostack, preserves_flags));
    }
}

/// Writes a 16-bit value to an x86 I/O port.
///
/// # Safety
/// Caller must run at ring 0 and address a valid I/O port.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline(always)]
pub unsafe fn outw(port: u16, val: u16) {
    // SAFETY: Caller guarantees ring-0 privilege and valid port number.
    unsafe {
        core::arch::asm!("out dx, ax", in("dx") port, in("ax") val, options(nostack, preserves_flags));
    }
}

/// Reads a 32-bit value from an x86 I/O port.
///
/// # Safety
/// Caller must run at ring 0 and address a valid I/O port.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline(always)]
pub unsafe fn inl(port: u16) -> u32 {
    let val: u32;
    // SAFETY: Caller guarantees ring-0 privilege and valid port number.
    unsafe {
        core::arch::asm!("in eax, dx", in("dx") port, out("eax") val, options(nostack, preserves_flags));
    }
    val
}

/// Writes a 32-bit value to an x86 I/O port.
///
/// # Safety
/// Caller must run at ring 0 and address a valid I/O port.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
#[inline(always)]
pub unsafe fn outl(port: u16, val: u32) {
    // SAFETY: Caller guarantees ring-0 privilege and valid port number.
    unsafe {
        core::arch::asm!("out dx, eax", in("dx") port, in("eax") val, options(nostack, preserves_flags));
    }
}
