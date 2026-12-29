use super::ashmem_file::ashmem_to_errno;
use super::binder_file::binder_to_errno;
use super::file::FdKind;
use super::namespace::vfs_to_errno;
use super::{
    uaccess, KernelSyscallRuntime, FD_CLOEXEC, FIOCLEX, FIONBIO, FIONCLEX, FIONREAD, O_NONBLOCK,
};
use alloc::vec::Vec;
use rusnux_ipc::ashmem::{
    AshmemIoctlArg, AshmemPin, ASHMEM_GET_NAME, ASHMEM_GET_PIN_STATUS, ASHMEM_GET_PROT_MASK,
    ASHMEM_GET_SIZE, ASHMEM_NAME_LEN, ASHMEM_PIN, ASHMEM_PURGE_ALL_CACHES, ASHMEM_SET_NAME,
    ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE, ASHMEM_UNPIN,
};
use rusnux_ipc::binder::{
    BinderFreezeInfo, BinderFrozenStatusInfo, BinderVersion, BinderWriteRead, BinderfsDevice,
    FlatBinderObject, BINDER_CTL_ADD, BINDER_FREEZE, BINDER_GET_FROZEN_INFO,
    BINDER_SET_CONTEXT_MGR, BINDER_SET_CONTEXT_MGR_EXT, BINDER_SET_MAX_THREADS, BINDER_THREAD_EXIT,
    BINDER_VERSION, BINDER_WRITE_READ,
};
use rusnux_linux_compat::errno::Errno;

const MAX_BINDER_RW_BUF: usize = 4096;

pub(super) fn sys_ioctl(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    cmd: u32,
    arg: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    let kind = match rt.fds.get(fd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match kind {
        FdKind::Binder { domain, .. } => {
            let pid = rt.pid as i32;
            match cmd {
                BINDER_VERSION => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let ver: BinderVersion = rt.ensure_binder_ctx(domain).protocol_version();
                    uaccess::write_user_val(arg, ver)?;
                    Ok(0)
                }
                BINDER_SET_MAX_THREADS => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let max: u32 = uaccess::read_user_val(arg)?;
                    rt.ensure_binder_ctx(domain)
                        .set_max_threads(max)
                        .map_err(binder_to_errno)?;
                    Ok(0)
                }
                BINDER_SET_CONTEXT_MGR => {
                    // Android passes literal integer 0 (not a pointer) for BINDER_SET_CONTEXT_MGR.
                    rt.ensure_binder_ctx(domain)
                        .set_context_mgr(pid, 0)
                        .map_err(binder_to_errno)?;
                    Ok(0)
                }
                BINDER_SET_CONTEXT_MGR_EXT => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let fbo: FlatBinderObject = uaccess::read_user_val(arg)?;
                    rt.ensure_binder_ctx(domain)
                        .set_context_mgr(pid, fbo.flags)
                        .map_err(binder_to_errno)?;
                    Ok(0)
                }
                BINDER_THREAD_EXIT => Ok(0),
                BINDER_FREEZE => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let info: BinderFreezeInfo = uaccess::read_user_val(arg)?;
                    rt.binder_freeze(domain, info)?;
                    Ok(0)
                }
                BINDER_GET_FROZEN_INFO => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let info: BinderFrozenStatusInfo = uaccess::read_user_val(arg)?;
                    let status = rt.binder_get_frozen_info(domain, info.pid)?;
                    uaccess::write_user_val(arg, status)?;
                    Ok(0)
                }
                BINDER_CTL_ADD => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let mut dev: BinderfsDevice = uaccess::read_user_val(arg)?;
                    let _id = KernelSyscallRuntime::binder_ctl_add_global(&mut dev)?;
                    uaccess::write_user_val(arg, dev)?;
                    Ok(0)
                }
                BINDER_WRITE_READ => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let mut bwr: BinderWriteRead = uaccess::read_user_val(arg)?;
                    if bwr.write_size > MAX_BINDER_RW_BUF as u64
                        || bwr.read_size > MAX_BINDER_RW_BUF as u64
                    {
                        return Err(Errno::EINVAL);
                    }
                    let write_buf = if bwr.write_size > 0 {
                        if bwr.write_buffer == 0 {
                            return Err(Errno::EFAULT);
                        }
                        let mut wb = alloc::vec![0u8; bwr.write_size as usize];
                        uaccess::copy_from_user(bwr.write_buffer as usize, &mut wb)?;
                        wb
                    } else {
                        Vec::new()
                    };
                    let mut read_buf = if bwr.read_size > 0 {
                        if bwr.read_buffer == 0 {
                            return Err(Errno::EFAULT);
                        }
                        alloc::vec![0u8; bwr.read_size as usize]
                    } else {
                        Vec::new()
                    };
                    let (wconsumed, rconsumed) = rt
                        .ensure_binder_ctx(domain)
                        .process_write_read(pid, &write_buf, &mut read_buf)
                        .map_err(binder_to_errno)?;
                    if rconsumed > 0 {
                        uaccess::copy_to_user(bwr.read_buffer as usize, &read_buf[..rconsumed])?;
                    }
                    bwr.write_consumed = wconsumed as u64;
                    bwr.read_consumed = rconsumed as u64;
                    uaccess::write_user_val(arg, bwr)?;
                    Ok(0)
                }
                _ => Err(Errno::ENOTTY),
            }
        }
        FdKind::Ashmem { id, .. } => match cmd {
            ASHMEM_PURGE_ALL_CACHES => Ok(rt.ashmem.purge_all()),
            ASHMEM_SET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let len = uaccess::copy_cstr_bytes_from_user(arg, &mut buf)?;
                let entry = rt.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                entry
                    .region
                    .ioctl(cmd, &mut AshmemIoctlArg::Name(&buf[..len]))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let entry = rt.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                let ret = entry
                    .region
                    .ioctl(cmd, &mut AshmemIoctlArg::NameOut(&mut buf))
                    .map_err(ashmem_to_errno)?;
                uaccess::copy_to_user(arg, &buf)?;
                Ok(ret as usize)
            }
            ASHMEM_SET_SIZE => {
                // Android passes size by value in `arg`, not as a pointer.
                let entry = rt.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                entry
                    .region
                    .ioctl(cmd, &mut AshmemIoctlArg::Size(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_SIZE => {
                let entry = rt.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                entry
                    .region
                    .ioctl(cmd, &mut AshmemIoctlArg::None)
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_SET_PROT_MASK => {
                // Android passes protection mask by value in `arg`, not as a pointer.
                let entry = rt.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                entry
                    .region
                    .ioctl(cmd, &mut AshmemIoctlArg::ProtMask(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_PROT_MASK => {
                let entry = rt.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                entry
                    .region
                    .ioctl(cmd, &mut AshmemIoctlArg::None)
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_PIN | ASHMEM_UNPIN | ASHMEM_GET_PIN_STATUS => {
                let pin = if arg == 0 {
                    if cmd == ASHMEM_GET_PIN_STATUS {
                        AshmemPin { offset: 0, len: 0 }
                    } else {
                        return Err(Errno::EFAULT);
                    }
                } else {
                    uaccess::read_user_val::<AshmemPin>(arg)?
                };
                let entry = rt.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                entry
                    .region
                    .ioctl(cmd, &mut AshmemIoctlArg::Pin(pin))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            _ => Err(Errno::ENOTTY),
        },
        FdKind::VfsFile { path, .. } => {
            if path == "/dev/tty" || path == "/dev/console" {
                return rt.tty_ioctl(fd, cmd, arg);
            }
            match cmd {
                FIOCLEX => {
                    if let Some(Some(entry)) = rt.fds.get_mut(fd as usize) {
                        entry.fd_flags |= FD_CLOEXEC;
                    }
                    Ok(0)
                }
                FIONCLEX => {
                    if let Some(Some(entry)) = rt.fds.get_mut(fd as usize) {
                        entry.fd_flags &= !FD_CLOEXEC;
                    }
                    Ok(0)
                }
                FIONBIO => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let on: i32 = uaccess::read_user_val(arg)?;
                    if let Some(Some(entry)) = rt.fds.get_mut(fd as usize) {
                        if on != 0 {
                            entry.status_flags |= O_NONBLOCK;
                        } else {
                            entry.status_flags &= !O_NONBLOCK;
                        }
                    }
                    Ok(0)
                }
                FIONREAD => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let avail = rt.fd_bytes_available(fd).unwrap_or(0);
                    uaccess::write_user_val(arg, avail as i32)?;
                    Ok(0)
                }
                _ => {
                    let vfs = rt.vfs.as_ref().ok_or(Errno::ENOTTY)?;
                    vfs.ioctl(&path, cmd, arg)
                        .map(|v| v as usize)
                        .map_err(vfs_to_errno)
                }
            }
        }
        FdKind::Stdin | FdKind::Stdout | FdKind::Stderr => rt.tty_ioctl(fd, cmd, arg),
        _ => match cmd {
            FIOCLEX => {
                if let Some(Some(entry)) = rt.fds.get_mut(fd as usize) {
                    entry.fd_flags |= FD_CLOEXEC;
                }
                Ok(0)
            }
            FIONCLEX => {
                if let Some(Some(entry)) = rt.fds.get_mut(fd as usize) {
                    entry.fd_flags &= !FD_CLOEXEC;
                }
                Ok(0)
            }
            FIONBIO => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let on: i32 = uaccess::read_user_val(arg)?;
                let nb = on != 0;
                let kind_copy = if let Some(Some(entry)) = rt.fds.get_mut(fd as usize) {
                    if nb {
                        entry.status_flags |= O_NONBLOCK;
                    } else {
                        entry.status_flags &= !O_NONBLOCK;
                    }
                    Some(entry.kind.clone())
                } else {
                    None
                };
                match kind_copy {
                    Some(FdKind::UnixSock { id }) => {
                        let _ = rt.unix_socks.set_nonblock(id, nb);
                    }
                    Some(FdKind::NetlinkSock { id }) => {
                        let _ = rt.netlink_socks.set_nonblock(id, nb);
                    }
                    Some(FdKind::InetSock { id }) => {
                        let _ = rt.inet_socks.set_nonblock(id, nb);
                    }
                    _ => {}
                }
                Ok(0)
            }
            FIONREAD => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let avail = rt.fd_bytes_available(fd).unwrap_or(0);
                uaccess::write_user_val(arg, avail as i32)?;
                Ok(0)
            }
            c if matches!(
                kind,
                FdKind::UnixSock { .. } | FdKind::NetlinkSock { .. } | FdKind::InetSock { .. }
            ) =>
            {
                rt.socket_ioctl(c, arg)
            }
            _ => Err(Errno::ENOTTY),
        },
    }
}
