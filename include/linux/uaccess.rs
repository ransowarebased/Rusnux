//! User memory access with Linux error numbers (`include/linux/uaccess.h`).
//! Each call applies to the address space of the calling task.

#[cfg(feature = "alloc")]
use alloc::string::String;
use rusnux_lib::usercopy::{self, CopyError};
use rusnux_uapi::errno::Errno;

fn map_err(err: CopyError) -> Errno {
    match err {
        CopyError::Fault => Errno::EFAULT,
        CopyError::Invalid => Errno::EINVAL,
        CopyError::NameTooLong => Errno::ENAMETOOLONG,
    }
}

/// `access_ok` plus the page permission check for `[addr, addr + len)`.
pub fn validate_user_range(addr: usize, len: usize, write: bool) -> Result<(), Errno> {
    usercopy::validate_user_range(addr, len, write).map_err(map_err)
}

/// Copies `dst.len()` bytes from user address `src`.
pub fn copy_from_user(src: usize, dst: &mut [u8]) -> Result<(), Errno> {
    usercopy::copy_from_user(src, dst).map_err(map_err)
}

/// Copies `src` to user address `dst`.
pub fn copy_to_user(dst: usize, src: &[u8]) -> Result<(), Errno> {
    usercopy::copy_to_user(dst, src).map_err(map_err)
}

/// Zeroes `len` bytes at user address `dst`.
pub fn clear_user(dst: usize, len: usize) -> Result<(), Errno> {
    usercopy::clear_user(dst, len).map_err(map_err)
}

/// `get_user` of a plain value.
pub fn read_user_val<T: Copy>(src: usize) -> Result<T, Errno> {
    usercopy::read_user_val(src).map_err(map_err)
}

/// `put_user` of a plain value.
pub fn write_user_val<T: Copy>(dst: usize, val: T) -> Result<(), Errno> {
    usercopy::write_user_val(dst, val).map_err(map_err)
}

/// Single volatile load of a user `u32`, as futexes need.
pub fn read_user_u32_volatile(src: usize) -> Result<u32, Errno> {
    usercopy::read_user_u32_volatile(src).map_err(map_err)
}

/// `strncpy_from_user` into `dst`, returning the string length.
pub fn copy_cstr_bytes_from_user(src: usize, dst: &mut [u8]) -> Result<usize, Errno> {
    usercopy::copy_cstr_bytes_from_user(src, dst).map_err(map_err)
}

/// `strndup_user`: a user string of at most `max_len` bytes.
#[cfg(feature = "alloc")]
pub fn copy_cstr_from_user(src: usize, max_len: usize) -> Result<String, Errno> {
    usercopy::copy_cstr_from_user(src, max_len).map_err(map_err)
}
