use super::{uaccess, KernelSyscallRuntime};
use core::mem::size_of;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Timeval;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ItimerVal {
    pub(super) it_interval: Timeval,
    pub(super) it_value: Timeval,
}

const _: () = {
    assert!(size_of::<ItimerVal>() == 32);
};

pub(super) fn sys_getitimer(
    rt: &mut KernelSyscallRuntime,
    which: i32,
    curr_value: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !(0..3).contains(&which) {
        return Err(Errno::EINVAL);
    }
    if curr_value == 0 {
        return Err(Errno::EFAULT);
    }
    uaccess::write_user_val(curr_value, rt.posix.itimers[which as usize])?;
    Ok(0)
}

pub(super) fn sys_setitimer(
    rt: &mut KernelSyscallRuntime,
    which: i32,
    new_value: usize,
    old_value: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !(0..3).contains(&which) {
        return Err(Errno::EINVAL);
    }
    let idx = which as usize;
    if old_value != 0 {
        uaccess::write_user_val(old_value, rt.posix.itimers[idx])?;
    }
    if new_value != 0 {
        let v: ItimerVal = uaccess::read_user_val(new_value)?;
        if v.it_value.tv_usec < 0
            || v.it_value.tv_usec >= 1_000_000
            || v.it_interval.tv_usec < 0
            || v.it_interval.tv_usec >= 1_000_000
        {
            return Err(Errno::EINVAL);
        }
        rt.posix.itimers[idx] = v;
    }
    Ok(0)
}
