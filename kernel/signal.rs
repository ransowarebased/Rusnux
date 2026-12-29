use super::{uaccess, KernelSyscallRuntime};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::SigAltStack;

// `sigprocmask` how values.
const SIG_BLOCK: i32 = 0;
const SIG_UNBLOCK: i32 = 1;
const SIG_SETMASK: i32 = 2;

pub(super) fn sys_rt_sigaction(
    rt: &mut KernelSyscallRuntime,
    _sig: i32,
    _act: usize,
    oldact: usize,
    _sigsetsize: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if oldact != 0 {
        uaccess::write_user_val(
            oldact,
            rusnux_linux_compat::types::KernelSigAction::default(),
        )?;
    }
    Ok(0)
}

pub(super) fn sys_rt_sigprocmask(
    rt: &mut KernelSyscallRuntime,
    how: i32,
    set: usize,
    oldset: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if sigsetsize != 8 && sigsetsize != 0 {
        return Err(Errno::EINVAL);
    }
    let prev = rt.posix.sig_mask;
    if set != 0 && sigsetsize == 8 {
        let val: u64 = uaccess::read_user_val(set)?;
        // SIGKILL (9) and SIGSTOP (19) can never be blocked.
        let unblockable = (1u64 << 8) | (1u64 << 18);
        match how {
            SIG_BLOCK => rt.posix.sig_mask = (prev | val) & !unblockable,
            SIG_UNBLOCK => rt.posix.sig_mask = prev & !val,
            SIG_SETMASK => rt.posix.sig_mask = val & !unblockable,
            _ => return Err(Errno::EINVAL),
        }
    }
    if oldset != 0 && sigsetsize == 8 {
        uaccess::write_user_val(oldset, prev)?;
    }
    Ok(0)
}

pub(super) fn sys_sigaltstack(
    rt: &mut KernelSyscallRuntime,
    ss: usize,
    old_ss: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if old_ss != 0 {
        uaccess::write_user_val(old_ss, rt.posix.sig_altstack)?;
    }
    if ss != 0 {
        let next: SigAltStack = uaccess::read_user_val(ss)?;
        rt.posix.sig_altstack = next;
    }
    Ok(0)
}

pub(super) fn sys_rt_sigpending(
    rt: &mut KernelSyscallRuntime,
    set: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if sigsetsize != 8 {
        return Err(Errno::EINVAL);
    }
    if set == 0 {
        return Err(Errno::EFAULT);
    }
    uaccess::write_user_val(set, rt.posix.sig_pending & rt.posix.sig_mask)?;
    Ok(0)
}

pub(super) fn sys_rt_sigsuspend(
    rt: &mut KernelSyscallRuntime,
    mask: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if sigsetsize != 8 {
        return Err(Errno::EINVAL);
    }
    let _new_mask: u64 = uaccess::read_user_val(mask)?;
    Err(Errno::EINTR)
}

pub(super) fn sys_rt_sigtimedwait(
    rt: &mut KernelSyscallRuntime,
    set: usize,
    _info: usize,
    _timeout: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if sigsetsize != 8 {
        return Err(Errno::EINVAL);
    }
    let _wait_set: u64 = uaccess::read_user_val(set)?;
    Err(Errno::EAGAIN)
}

pub(super) fn sys_tkill(rt: &mut KernelSyscallRuntime, tid: i32, sig: i32) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !(0..=64).contains(&sig) {
        return Err(Errno::EINVAL);
    }
    if tid != 0 && tid as u64 != rt.tid {
        return Err(Errno::ESRCH);
    }
    if sig > 0 {
        rt.posix.sig_pending |= 1u64 << ((sig - 1) as u32);
    }
    Ok(0)
}
