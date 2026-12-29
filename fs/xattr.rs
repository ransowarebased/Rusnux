use super::{KernelSyscallRuntime, AT_FDCWD};
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_setxattr(
    rt: &mut KernelSyscallRuntime,
    path: usize,
    name: usize,
    _value: usize,
    _size: usize,
    _flags: i32,
    _follow: bool,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let _ = rt.resolve_at(AT_FDCWD, path)?;
    let _ = rt.read_cstr(name, 255)?;
    Err(Errno::EOPNOTSUPP)
}

pub(super) fn sys_fsetxattr(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    name: usize,
    _value: usize,
    _size: usize,
    _flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 || rt.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
        return Err(Errno::EBADF);
    }
    let _ = rt.read_cstr(name, 255)?;
    Err(Errno::EOPNOTSUPP)
}

pub(super) fn sys_getxattr(
    rt: &mut KernelSyscallRuntime,
    path: usize,
    name: usize,
    _value: usize,
    _size: usize,
    _follow: bool,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let p = rt.resolve_at(AT_FDCWD, path)?;
    let _ = rt.read_cstr(name, 255)?;
    rt.ensure_path_exists(&p)?;
    Err(Errno::ENODATA)
}

pub(super) fn sys_fgetxattr(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    name: usize,
    _value: usize,
    _size: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 || rt.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
        return Err(Errno::EBADF);
    }
    let _ = rt.read_cstr(name, 255)?;
    Err(Errno::ENODATA)
}

pub(super) fn sys_listxattr(
    rt: &mut KernelSyscallRuntime,
    path: usize,
    _list: usize,
    _size: usize,
    _follow: bool,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let p = rt.resolve_at(AT_FDCWD, path)?;
    rt.ensure_path_exists(&p)?;
    Ok(0)
}

pub(super) fn sys_flistxattr(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    _list: usize,
    _size: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 || rt.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
        return Err(Errno::EBADF);
    }
    Ok(0)
}

pub(super) fn sys_removexattr(
    rt: &mut KernelSyscallRuntime,
    path: usize,
    name: usize,
    _follow: bool,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let p = rt.resolve_at(AT_FDCWD, path)?;
    let _ = rt.read_cstr(name, 255)?;
    rt.ensure_path_exists(&p)?;
    Err(Errno::ENODATA)
}

pub(super) fn sys_fremovexattr(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    name: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 || rt.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
        return Err(Errno::EBADF);
    }
    let _ = rt.read_cstr(name, 255)?;
    Err(Errno::ENODATA)
}
