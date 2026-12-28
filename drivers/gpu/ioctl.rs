//! Linux AArch64 `asm-generic/ioctl.h` encoding helpers (`no_std`).

/// Bit width of the ioctl command number field.
pub const IOC_NRBITS: u32 = 8;
/// Bit width of the ioctl type (magic byte) field.
pub const IOC_TYPEBITS: u32 = 8;
/// Bit width of the ioctl argument size field.
pub const IOC_SIZEBITS: u32 = 14;
/// Bit width of the ioctl transfer direction field.
pub const IOC_DIRBITS: u32 = 2;

/// Bit shift of the ioctl command number field.
pub const IOC_NRSHIFT: u32 = 0;
/// Bit shift of the ioctl type (magic byte) field.
pub const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
/// Bit shift of the ioctl argument size field.
pub const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
/// Bit shift of the ioctl transfer direction field.
pub const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

/// Direction flag indicating no userspace data transfer.
pub const IOC_NONE: u32 = 0;
/// Direction flag indicating userspace-to-kernel data transfer (`_IOW`).
pub const IOC_WRITE: u32 = 1;
/// Direction flag indicating kernel-to-userspace data transfer (`_IOR`).
pub const IOC_READ: u32 = 2;

/// Encodes a Linux `asm-generic` ioctl request code from direction, magic type, number, and size.
#[inline]
pub const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | (nr as u32)
        | (((size as u32) & ((1 << IOC_SIZEBITS) - 1)) << IOC_SIZESHIFT)
}

/// Encodes a write-only (`_IOW`) ioctl request code carrying a value of type `T`.
#[inline]
pub const fn iow<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_WRITE, ty, nr, core::mem::size_of::<T>())
}

/// Encodes a bidirectional (`_IOWR`) ioctl request code carrying a value of type `T`.
#[inline]
pub const fn iowr<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, core::mem::size_of::<T>())
}
