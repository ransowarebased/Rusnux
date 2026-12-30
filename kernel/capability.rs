use rusnux_linux::uaccess;
use super::KernelSyscallRuntime;
use rusnux_linux_compat::errno::Errno;

use rusnux_uapi::linux::capability::*;

pub(super) fn sys_capget(
    _rt: &mut KernelSyscallRuntime,
    hdrp: usize,
    datap: usize,
) -> Result<usize, Errno> {
    if hdrp == 0 {
        return Err(Errno::EFAULT);
    }
    let mut hdr: CapUserHeader = uaccess::read_user_val(hdrp)?;
    if hdr.version != LINUX_CAPABILITY_VERSION_3 {
        hdr.version = LINUX_CAPABILITY_VERSION_3;
        uaccess::write_user_val(hdrp, hdr)?;
        return if datap == 0 {
            Ok(0)
        } else {
            Err(Errno::EINVAL)
        };
    }
    if datap != 0 {
        let full = CapUserData {
            effective: u32::MAX,
            permitted: u32::MAX,
            inheritable: 0,
        };
        uaccess::write_user_val(datap, [full, full])?;
    }
    Ok(0)
}

pub(super) fn sys_capset(
    _rt: &mut KernelSyscallRuntime,
    hdrp: usize,
    datap: usize,
) -> Result<usize, Errno> {
    if hdrp == 0 {
        return Err(Errno::EFAULT);
    }
    let hdr: CapUserHeader = uaccess::read_user_val(hdrp)?;
    if hdr.version != LINUX_CAPABILITY_VERSION_3 {
        return Err(Errno::EINVAL);
    }
    if datap == 0 {
        return Err(Errno::EFAULT);
    }
    let _data: [CapUserData; 2] = uaccess::read_user_val(datap)?;
    Ok(0)
}
