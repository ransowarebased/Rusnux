use rusnux_security::selinux::hooks::MacHooks;
use rusnux_linux::uaccess;
use super::KernelSyscallRuntime;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_getgroups(
    rt: &mut KernelSyscallRuntime,
    size: i32,
    list: usize,
) -> Result<usize, Errno> {
    let n = rt.cred.groups.len();
    if size == 0 {
        return Ok(n);
    }
    let size = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
    if size < n {
        return Err(Errno::EINVAL);
    }
    if n > 0 {
        if list == 0 {
            return Err(Errno::EFAULT);
        }
        for (i, &gid) in rt.cred.groups.iter().enumerate() {
            let dst = list
                .checked_add(i.checked_mul(size_of::<u32>()).ok_or(Errno::EFAULT)?)
                .ok_or(Errno::EFAULT)?;
            uaccess::write_user_val(dst, gid)?;
        }
    }
    Ok(n)
}

pub(super) fn sys_setgroups(
    rt: &mut KernelSyscallRuntime,
    size: i32,
    list: usize,
) -> Result<usize, Errno> {
    if rt.cred.euid != 0 {
        return Err(Errno::EPERM);
    }
    rt.mac_capable(super::CAP_SETGID)?;
    if !(0..=64).contains(&size) {
        return Err(Errno::EINVAL);
    }
    let n = usize::try_from(size).map_err(|_| Errno::EINVAL)?;
    if n > 0 && list == 0 {
        return Err(Errno::EFAULT);
    }
    let mut next = Vec::with_capacity(n);
    for i in 0..n {
        let src = list
            .checked_add(i.checked_mul(size_of::<u32>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        next.push(uaccess::read_user_val::<u32>(src)?);
    }
    rt.cred_mut().groups = next;
    Ok(0)
}
