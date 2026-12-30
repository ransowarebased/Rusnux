//! security.selinux through path, l* and f* syscall variants.

use rusnux_security::selinux::SELINUX_MAX_CONTEXT_LEN;
use rusnux_uapi::errno::Errno;

pub const NAME: &str = "security.selinux";
const CREATE: i32 = 1;
const REPLACE: i32 = 2;

pub fn output<U: crate::read_write::UserIo>(
    ptr: usize,
    size: usize,
    data: &[u8],
) -> Result<usize, Errno> {
    if size > 0 && !data.is_empty() {
        if size < data.len() {
            return Err(Errno::ERANGE);
        }
        U::copy_to_user(ptr, data)?;
    }
    Ok(data.len())
}

pub fn validate_set(flags: i32, size: usize, exists: bool) -> Result<(), Errno> {
    if !matches!(flags, 0 | CREATE | REPLACE) || !(1..=SELINUX_MAX_CONTEXT_LEN).contains(&size) {
        return Err(Errno::EINVAL);
    }
    if flags == CREATE && exists {
        return Err(Errno::EEXIST);
    }
    if flags == REPLACE && !exists {
        return Err(Errno::ENODATA);
    }
    Ok(())
}
