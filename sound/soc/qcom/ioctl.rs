//! Linux AArch64 `asm-generic/ioctl.h` encoding helpers (`no_std`).

/// Number of bits reserved for the ioctl command number field.
pub const IOC_NRBITS: u32 = 8;
/// Number of bits reserved for the ioctl type (magic) field.
pub const IOC_TYPEBITS: u32 = 8;
/// Number of bits reserved for the ioctl argument size field.
pub const IOC_SIZEBITS: u32 = 14;
/// Number of bits reserved for the ioctl direction field.
pub const IOC_DIRBITS: u32 = 2;

/// Bit shift of the ioctl command number field.
pub const IOC_NRSHIFT: u32 = 0;
/// Bit shift of the ioctl type (magic) field.
pub const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
/// Bit shift of the ioctl argument size field.
pub const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
/// Bit shift of the ioctl direction field.
pub const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

/// Direction flag indicating no data transfer.
pub const IOC_NONE: u32 = 0;
/// Direction flag indicating userspace-to-kernel data transfer (`_IOW`).
pub const IOC_WRITE: u32 = 1;
/// Direction flag indicating kernel-to-userspace data transfer (`_IOR`).
pub const IOC_READ: u32 = 2;

/// Encodes a raw ioctl request code matching `_IOC(dir, ty, nr, size)`.
#[inline]
pub const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | (nr as u32)
        | (((size as u32) & ((1 << IOC_SIZEBITS) - 1)) << IOC_SIZESHIFT)
}

/// Encodes an ioctl request code with no payload (`_IO(ty, nr)`).
#[inline]
pub const fn io(ty: u8, nr: u8) -> u32 {
    ioc(IOC_NONE, ty, nr, 0)
}

/// Encodes a read ioctl request code sized for `T` (`_IOR(ty, nr, T)`).
#[inline]
pub const fn ior<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_READ, ty, nr, core::mem::size_of::<T>())
}

/// Encodes a write ioctl request code sized for `T` (`_IOW(ty, nr, T)`).
#[inline]
pub const fn iow<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_WRITE, ty, nr, core::mem::size_of::<T>())
}

/// Encodes a bidirectional read/write ioctl request code sized for `T` (`_IOWR(ty, nr, T)`).
#[inline]
pub const fn iowr<T>(ty: u8, nr: u8) -> u32 {
    ioc(IOC_READ | IOC_WRITE, ty, nr, core::mem::size_of::<T>())
}
