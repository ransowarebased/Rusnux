//! Kernel `Errno` wrappers over [`rusnux_lib::usercopy`].

use crate::KernelSyscallRuntime;
use alloc::string::String;
use rusnux_lib::usercopy::{self, CopyError};
use rusnux_linux_compat::errno::Errno;

fn map_err(err: CopyError) -> Errno {
    match err {
        CopyError::Fault => Errno::EFAULT,
        CopyError::Invalid => Errno::EINVAL,
        CopyError::NameTooLong => Errno::ENAMETOOLONG,
    }
}

pub(crate) fn validate_user_range(addr: usize, len: usize, write: bool) -> Result<(), Errno> {
    usercopy::validate_user_range(addr, len, write).map_err(map_err)
}

pub(crate) fn copy_from_user(src: usize, dst: &mut [u8]) -> Result<(), Errno> {
    usercopy::copy_from_user(src, dst).map_err(map_err)
}

pub(crate) fn copy_to_user(dst: usize, src: &[u8]) -> Result<(), Errno> {
    usercopy::copy_to_user(dst, src).map_err(map_err)
}

pub(crate) fn read_user_val<T: Copy>(src: usize) -> Result<T, Errno> {
    usercopy::read_user_val(src).map_err(map_err)
}

pub(crate) fn write_user_val<T: Copy>(dst: usize, val: T) -> Result<(), Errno> {
    usercopy::write_user_val(dst, val).map_err(map_err)
}

pub(crate) fn read_user_u32_volatile(src: usize) -> Result<u32, Errno> {
    usercopy::read_user_u32_volatile(src).map_err(map_err)
}

pub(crate) fn copy_cstr_bytes_from_user(src: usize, dst: &mut [u8]) -> Result<usize, Errno> {
    usercopy::copy_cstr_bytes_from_user(src, dst).map_err(map_err)
}

pub(crate) fn copy_cstr_from_user(src: usize, max_len: usize) -> Result<String, Errno> {
    usercopy::copy_cstr_from_user(src, max_len).map_err(map_err)
}

impl KernelSyscallRuntime {
    pub(crate) fn read_cstr(&self, ptr: usize, max_len: usize) -> Result<String, Errno> {
        copy_cstr_from_user(ptr, max_len)
    }
}
