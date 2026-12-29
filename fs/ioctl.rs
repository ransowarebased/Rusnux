use super::ashmem_to_errno;
use super::binder_file::binder_to_errno;
use super::file::FdKind;
use super::namespace::vfs_to_errno;
use super::{
    uaccess, KernelSyscallRuntime, FD_CLOEXEC, FIOCLEX, FIONBIO, FIONCLEX, FIONREAD, O_NONBLOCK,
};
use crate::mm::pmm::pmm_free_frame;
use alloc::vec::Vec;
use rusnux_ipc::ashmem::{
    AshmemIoctlArg, AshmemPin, ASHMEM_GET_NAME, ASHMEM_GET_PIN_STATUS, ASHMEM_GET_PROT_MASK,
    ASHMEM_GET_SIZE, ASHMEM_NAME_LEN, ASHMEM_PIN, ASHMEM_PURGE_ALL_CACHES, ASHMEM_SET_NAME,
    ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE, ASHMEM_UNPIN,
};
use rusnux_ipc::binder::{
    BinderBufferObject, BinderContext, BinderError, BinderFdArrayObject, BinderFdObject,
    BinderFreezeInfo, BinderFrozenStatusInfo, BinderHandleCookie, BinderObjectHeader,
    BinderTransactionData, BinderTransactionDataSg, BinderVersion, BinderWriteRead,
    BinderfsDevice, FlatBinderObject, BC_ACQUIRE, BC_CLEAR_DEATH_NOTIFICATION, BC_DEAD_BINDER_DONE,
    BC_DECREFS, BC_ENTER_LOOPER, BC_EXIT_LOOPER, BC_FREE_BUFFER, BC_INCREFS, BC_REGISTER_LOOPER,
    BC_RELEASE, BC_REPLY, BC_REPLY_SG, BC_REQUEST_DEATH_NOTIFICATION, BC_TRANSACTION,
    BC_TRANSACTION_SG, BINDER_CTL_ADD, BINDER_FREEZE, BINDER_GET_FROZEN_INFO,
    BINDER_SET_CONTEXT_MGR, BINDER_SET_CONTEXT_MGR_EXT, BINDER_SET_MAX_THREADS, BINDER_THREAD_EXIT,
    BINDER_TYPE_FD, BINDER_TYPE_FDA, BINDER_VERSION, BINDER_WRITE_READ,
};
use rusnux_linux_compat::errno::Errno;

const MAX_BINDER_RW_BUF: usize = 4096;
const MAX_BINDER_FDA_FDS: usize = 64;

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(u32::from_le_bytes(bytes))
}

fn read_pod_le<T: Copy>(buf: &[u8], pos: usize) -> Option<T> {
    let sz = core::mem::size_of::<T>();
    let end = pos.checked_add(sz)?;
    let slice = buf.get(pos..end)?;
    // SAFETY: `T` is a plain-old-data `#[repr(C)]` Binder ABI struct and `slice`
    // has exact length `size_of::<T>()`; `read_unaligned` handles arbitrary alignment.
    Some(unsafe { core::ptr::read_unaligned(slice.as_ptr().cast::<T>()) })
}

fn translate_binder_txn_fds(
    rt: &mut KernelSyscallRuntime,
    ctx: &mut BinderContext,
    from_pid: i32,
    txn: &BinderTransactionData,
) -> Result<(), Errno> {
    if txn.offsets_size == 0 || txn.data_offsets == 0 || txn.data_buffer == 0 {
        return Ok(());
    }
    if (txn.offsets_size % 8) != 0 {
        return Err(Errno::EINVAL);
    }
    let target_node = match ctx.resolve_handle(from_pid, txn.target as u32) {
        Ok(n) => n,
        Err(_) => return Ok(()),
    };
    let to_pid = target_node.owner_pid;
    let obj_count = (txn.offsets_size as usize / 8).min(MAX_BINDER_FDA_FDS);
    let data_base = txn.data_buffer as usize;
    let offsets_base = txn.data_offsets as usize;

    for i in 0..obj_count {
        let off_addr = offsets_base
            .checked_add(i.checked_mul(8).ok_or(Errno::EINVAL)?)
            .ok_or(Errno::EINVAL)?;
        let obj_off: u64 = uaccess::read_user_val(off_addr)?;
        if obj_off >= txn.data_size {
            return Err(Errno::EINVAL);
        }
        let obj_addr = data_base.checked_add(obj_off as usize).ok_or(Errno::EFAULT)?;
        let hdr: BinderObjectHeader = uaccess::read_user_val(obj_addr)?;
        match hdr.obj_type {
            BINDER_TYPE_FD => {
                let mut fd_obj: BinderFdObject = uaccess::read_user_val(obj_addr)?;
                let mut dup_err: Option<Errno> = None;
                let res = ctx.translate_fd_object(from_pid, to_pid, &mut fd_obj, |_from, src_fd| {
                    let kind = rt.dup_fd_kind(src_fd).map_err(|e| {
                        dup_err = Some(e);
                        match e {
                            Errno::EMFILE => BinderError::FdLimit,
                            _ => BinderError::InvalidHandle,
                        }
                    })?;
                    rt.install_transferred_fd(kind, false).map_err(|e| {
                        dup_err = Some(e);
                        match e {
                            Errno::EMFILE => BinderError::FdLimit,
                            _ => BinderError::InvalidHandle,
                        }
                    })
                });
                if let Err(e) = res {
                    return Err(dup_err.unwrap_or_else(|| binder_to_errno(e)));
                }
                uaccess::write_user_val(obj_addr, fd_obj)?;
            }
            BINDER_TYPE_FDA => {
                let fda: BinderFdArrayObject = uaccess::read_user_val(obj_addr)?;
                if fda.num_fds == 0 {
                    continue;
                }
                if fda.num_fds > MAX_BINDER_FDA_FDS as u64 {
                    return Err(Errno::EINVAL);
                }
                let parent_idx = fda.parent as usize;
                if parent_idx >= obj_count {
                    return Err(Errno::EINVAL);
                }
                let parent_off_addr = offsets_base
                    .checked_add(parent_idx.checked_mul(8).ok_or(Errno::EINVAL)?)
                    .ok_or(Errno::EINVAL)?;
                let parent_off: u64 = uaccess::read_user_val(parent_off_addr)?;
                let parent_addr = data_base
                    .checked_add(parent_off as usize)
                    .ok_or(Errno::EFAULT)?;
                let parent_buf: BinderBufferObject = uaccess::read_user_val(parent_addr)?;
                let fds_bytes = (fda.num_fds as usize)
                    .checked_mul(4)
                    .ok_or(Errno::EINVAL)?;
                let fds_end = (fda.parent_offset as usize)
                    .checked_add(fds_bytes)
                    .ok_or(Errno::EINVAL)?;
                if (fds_end as u64) > parent_buf.length || parent_buf.buffer == 0 {
                    return Err(Errno::EINVAL);
                }
                let fds_addr = (parent_buf.buffer as usize)
                    .checked_add(fda.parent_offset as usize)
                    .ok_or(Errno::EFAULT)?;
                let mut raw = alloc::vec![0u8; fds_bytes];
                uaccess::copy_from_user(fds_addr, &mut raw)?;
                let mut fds = Vec::with_capacity(fda.num_fds as usize);
                for chunk in raw.chunks_exact(4) {
                    fds.push(i32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
                let mut dup_err: Option<Errno> = None;
                let res =
                    ctx.translate_fd_array(from_pid, to_pid, &fda, &mut fds, |_from, src_fd| {
                        let kind = rt.dup_fd_kind(src_fd).map_err(|e| {
                            dup_err = Some(e);
                            match e {
                                Errno::EMFILE => BinderError::FdLimit,
                                _ => BinderError::InvalidHandle,
                            }
                        })?;
                        rt.install_transferred_fd(kind, false).map_err(|e| {
                            dup_err = Some(e);
                            match e {
                                Errno::EMFILE => BinderError::FdLimit,
                                _ => BinderError::InvalidHandle,
                            }
                        })
                    });
                if let Err(e) = res {
                    return Err(dup_err.unwrap_or_else(|| binder_to_errno(e)));
                }
                for (slot, dst_fd) in raw.chunks_exact_mut(4).zip(fds.iter()) {
                    slot.copy_from_slice(&dst_fd.to_le_bytes());
                }
                uaccess::copy_to_user(fds_addr, &raw)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn translate_binder_write_fds(
    rt: &mut KernelSyscallRuntime,
    ctx: &mut BinderContext,
    from_pid: i32,
    write_buf: &[u8],
) -> Result<(), Errno> {
    let mut pos = 0usize;
    while let Some(cmd) = read_u32_le(write_buf, &mut pos) {
        match cmd {
            BC_TRANSACTION => {
                let sz = core::mem::size_of::<BinderTransactionData>();
                let Some(txn) = read_pod_le::<BinderTransactionData>(write_buf, pos) else {
                    break;
                };
                pos += sz;
                translate_binder_txn_fds(rt, ctx, from_pid, &txn)?;
            }
            BC_TRANSACTION_SG => {
                let sz = core::mem::size_of::<BinderTransactionDataSg>();
                let Some(sg) = read_pod_le::<BinderTransactionDataSg>(write_buf, pos) else {
                    break;
                };
                pos += sz;
                translate_binder_txn_fds(rt, ctx, from_pid, &sg.transaction_data)?;
            }
            BC_REPLY => {
                let sz = core::mem::size_of::<BinderTransactionData>();
                if pos + sz > write_buf.len() {
                    break;
                }
                pos += sz;
            }
            BC_REPLY_SG => {
                let sz = core::mem::size_of::<BinderTransactionDataSg>();
                if pos + sz > write_buf.len() {
                    break;
                }
                pos += sz;
            }
            BC_FREE_BUFFER | BC_DEAD_BINDER_DONE => {
                if pos + 8 > write_buf.len() {
                    break;
                }
                pos += 8;
            }
            BC_INCREFS | BC_ACQUIRE | BC_RELEASE | BC_DECREFS => {
                if pos + 4 > write_buf.len() {
                    break;
                }
                pos += 4;
            }
            BC_ENTER_LOOPER | BC_REGISTER_LOOPER | BC_EXIT_LOOPER => {}
            BC_REQUEST_DEATH_NOTIFICATION | BC_CLEAR_DEATH_NOTIFICATION => {
                let sz = core::mem::size_of::<BinderHandleCookie>();
                if pos + sz > write_buf.len() {
                    break;
                }
                pos += sz;
            }
            _ => break,
        }
    }
    Ok(())
}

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
                    if !write_buf.is_empty() {
                        let idx = KernelSyscallRuntime::binder_index(domain);
                        let _ = rt.ensure_binder_ctx(domain);
                        let mut ctx = rt.binders[idx].take().ok_or(Errno::EBADF)?;
                        let fds_res = translate_binder_write_fds(rt, &mut ctx, pid, &write_buf);
                        rt.binders[idx] = Some(ctx);
                        fds_res?;
                    }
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
            ASHMEM_PURGE_ALL_CACHES => {
                if rt.euid != 0 {
                    return Err(Errno::EPERM);
                }
                Ok(rt.ashmem.purge_all_with(pmm_free_frame))
            }
            ASHMEM_SET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let len = uaccess::copy_cstr_bytes_from_user(arg, &mut buf)?;
                rt.ashmem
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Name(&buf[..len]))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let ret = rt
                    .ashmem
                    .ioctl(id, cmd, &mut AshmemIoctlArg::NameOut(&mut buf))
                    .map_err(ashmem_to_errno)?;
                uaccess::copy_to_user(arg, &buf)?;
                Ok(ret as usize)
            }
            ASHMEM_SET_SIZE => {
                // Android passes size by value in `arg`, not as a pointer.
                rt.ashmem
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Size(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_SIZE => rt
                .ashmem
                .ioctl(id, cmd, &mut AshmemIoctlArg::None)
                .map(|v| v as usize)
                .map_err(ashmem_to_errno),
            ASHMEM_SET_PROT_MASK => {
                // Android passes protection mask by value in `arg`, not as a pointer.
                rt.ashmem
                    .ioctl(id, cmd, &mut AshmemIoctlArg::ProtMask(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_PROT_MASK => rt
                .ashmem
                .ioctl(id, cmd, &mut AshmemIoctlArg::None)
                .map(|v| v as usize)
                .map_err(ashmem_to_errno),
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
                rt.ashmem
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Pin(pin))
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
