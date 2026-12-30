use super::ashmem_to_errno;
use super::binder_file::{binder_ctl_add_global, binder_to_errno, with_binder_ctx};
use super::file::FdKind;
use super::mmap::{copy_from_phys_page, copy_to_phys_page, zero_phys_range};
use super::namespace::vfs_to_errno;
use super::{
    uaccess, KernelSyscallRuntime, FD_CLOEXEC, FIOCLEX, FIONBIO, FIONCLEX, FIONREAD, O_NONBLOCK,
};
use crate::mm::pmm::pmm_free_frame;
use crate::task::{request_block, wake_binder_waiters, WaitReason, WaitRequest};
use alloc::vec::Vec;
use rusnux_ipc::ashmem::{
    AshmemIoctlArg, AshmemPin, ASHMEM_GET_NAME, ASHMEM_GET_PIN_STATUS, ASHMEM_GET_PROT_MASK,
    ASHMEM_GET_SIZE, ASHMEM_NAME_LEN, ASHMEM_PIN, ASHMEM_PURGE_ALL_CACHES, ASHMEM_SET_NAME,
    ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE, ASHMEM_UNPIN,
};
use rusnux_ipc::binder::{
    BinderError, BinderFdObject, BinderFreezeInfo, BinderFrozenStatusInfo, BinderHandleCookie,
    BinderObjectHeader, BinderTransactionData, BinderTransactionDataSg, BinderVersion,
    BinderWriteRead, BinderfsDevice, FlatBinderObject, BC_ACQUIRE, BC_CLEAR_DEATH_NOTIFICATION,
    BC_DEAD_BINDER_DONE, BC_DECREFS, BC_ENTER_LOOPER, BC_EXIT_LOOPER, BC_FREE_BUFFER, BC_INCREFS,
    BC_REGISTER_LOOPER, BC_RELEASE, BC_REPLY, BC_REPLY_SG, BC_REQUEST_DEATH_NOTIFICATION,
    BC_TRANSACTION, BC_TRANSACTION_SG, BINDER_CTL_ADD, BINDER_FREEZE, BINDER_GET_FROZEN_INFO,
    BINDER_SET_CONTEXT_MGR, BINDER_SET_CONTEXT_MGR_EXT, BINDER_SET_MAX_THREADS, BINDER_THREAD_EXIT,
    BINDER_TYPE_FD, BINDER_VERSION, BINDER_WRITE_READ, MAX_TRACKED_PAGES, PAGE_SIZE,
};
use rusnux_linux_compat::errno::Errno;

const MAX_BINDER_RW_BUF: usize = 4096;
const MAX_BINDER_OFFSETS_BYTES: usize = 64 * 8;
const MAX_BINDER_ARENA_COPY: usize = MAX_TRACKED_PAGES * PAGE_SIZE;

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let end = pos.checked_add(8)?;
    let bytes: [u8; 8] = buf.get(*pos..end)?.try_into().ok()?;
    *pos = end;
    Some(u64::from_le_bytes(bytes))
}

fn read_pod_le<T: Copy>(buf: &[u8], pos: usize) -> Option<T> {
    let sz = core::mem::size_of::<T>();
    let end = pos.checked_add(sz)?;
    let slice = buf.get(pos..end)?;
    // SAFETY: `T` is a plain-old-data `#[repr(C)]` Binder ABI struct and `slice`
    // has exact length `size_of::<T>()`; `read_unaligned` handles arbitrary alignment.
    Some(unsafe { core::ptr::read_unaligned(slice.as_ptr().cast::<T>()) })
}

fn read_precopied(
    data_addr: u64,
    data_bytes: &[u8],
    offsets_addr: u64,
    offsets_bytes: &[u8],
    addr: u64,
    dst: &mut [u8],
) -> Result<(), BinderError> {
    if dst.is_empty() {
        return Ok(());
    }
    if !data_bytes.is_empty() {
        let end = data_addr
            .checked_add(data_bytes.len() as u64)
            .ok_or(BinderError::BufferOutOfBounds)?;
        let req_end = addr
            .checked_add(dst.len() as u64)
            .ok_or(BinderError::BufferOutOfBounds)?;
        if addr >= data_addr && req_end <= end {
            let off = (addr - data_addr) as usize;
            dst.copy_from_slice(&data_bytes[off..off + dst.len()]);
            return Ok(());
        }
    }
    if !offsets_bytes.is_empty() {
        let end = offsets_addr
            .checked_add(offsets_bytes.len() as u64)
            .ok_or(BinderError::BufferOutOfBounds)?;
        let req_end = addr
            .checked_add(dst.len() as u64)
            .ok_or(BinderError::BufferOutOfBounds)?;
        if addr >= offsets_addr && req_end <= end {
            let off = (addr - offsets_addr) as usize;
            dst.copy_from_slice(&offsets_bytes[off..off + dst.len()]);
            return Ok(());
        }
    }
    Err(BinderError::BufferOutOfBounds)
}

fn take_duped_fd(duped_fds: &mut [(i32, i32, bool)], src_fd: i32) -> Result<i32, BinderError> {
    if let Some(slot) = duped_fds
        .iter_mut()
        .find(|(s, _, used)| *s == src_fd && !*used)
    {
        slot.2 = true;
        return Ok(slot.1);
    }
    Err(BinderError::InvalidHandle)
}

struct PreCopiedTxn {
    data_addr: u64,
    data_bytes: Vec<u8>,
    offsets_addr: u64,
    offsets_bytes: Vec<u8>,
    /// Pre-duplicated `(src_fd, dst_fd, consumed)` pairs allocated outside `BINDER_GLOBAL`.
    duped_fds: Vec<(i32, i32, bool)>,
}

impl PreCopiedTxn {
    fn empty() -> Self {
        Self {
            data_addr: 0,
            data_bytes: Vec::new(),
            offsets_addr: 0,
            offsets_bytes: Vec::new(),
            duped_fds: Vec::new(),
        }
    }
}

/// Copies sender payload + offsets into kernel buffers and pre-duplicates any
/// `BINDER_TYPE_FD` descriptors strictly **outside** `BINDER_GLOBAL`.
fn precopy_binder_txn(
    rt: &mut KernelSyscallRuntime,
    txn: &BinderTransactionData,
) -> Result<PreCopiedTxn, Errno> {
    let mut pre = PreCopiedTxn::empty();
    let data_size = txn.data_size as usize;
    let offsets_size = txn.offsets_size as usize;
    if data_size > MAX_BINDER_ARENA_COPY || offsets_size > MAX_BINDER_OFFSETS_BYTES {
        return Err(Errno::EINVAL);
    }
    if offsets_size % 8 != 0 {
        return Err(Errno::EINVAL);
    }
    if data_size > 0 {
        if txn.data_buffer == 0 {
            return Err(Errno::EFAULT);
        }
        let mut dbuf = alloc::vec![0u8; data_size];
        uaccess::copy_from_user(txn.data_buffer as usize, &mut dbuf)?;
        pre.data_addr = txn.data_buffer;
        pre.data_bytes = dbuf;
    }
    if offsets_size > 0 {
        if txn.data_offsets == 0 {
            return Err(Errno::EFAULT);
        }
        let mut obuf = alloc::vec![0u8; offsets_size];
        uaccess::copy_from_user(txn.data_offsets as usize, &mut obuf)?;
        pre.offsets_addr = txn.data_offsets;
        pre.offsets_bytes = obuf;
    }
    let num_offsets = offsets_size / 8;
    for i in 0..num_offsets {
        let Some(obj_off) = read_pod_le::<u64>(&pre.offsets_bytes, i * 8) else {
            break;
        };
        let obj_off = obj_off as usize;
        if let Some(hdr) = read_pod_le::<BinderObjectHeader>(&pre.data_bytes, obj_off) {
            if hdr.obj_type == BINDER_TYPE_FD {
                if let Some(fd_obj) = read_pod_le::<BinderFdObject>(&pre.data_bytes, obj_off) {
                    let src_fd = fd_obj.fd as i32;
                    let kind = match rt.dup_fd_kind(src_fd) {
                        Ok(k) => k,
                        Err(e) => {
                            drop_unused_duped_fds(rt, &mut [pre]);
                            return Err(e);
                        }
                    };
                    let dst_fd = match rt.install_transferred_fd(kind, false) {
                        Ok(fd) => fd,
                        Err(e) => {
                            drop_unused_duped_fds(rt, &mut [pre]);
                            return Err(e);
                        }
                    };
                    pre.duped_fds.push((src_fd, dst_fd, false));
                }
            }
        }
    }
    Ok(pre)
}

fn drop_unused_duped_fds(rt: &mut KernelSyscallRuntime, pres: &mut [PreCopiedTxn]) {
    for pre in pres.iter_mut() {
        for &(_, dst_fd, consumed) in &pre.duped_fds {
            if !consumed {
                let taken = rt.files.lock().fds.get_mut(dst_fd as usize).and_then(Option::take);
                if let Some(entry) = taken {
                    rt.drop_fd_kind(entry.kind);
                }
            }
        }
        pre.duped_fds.clear();
    }
}

enum ParsedBinderCmd {
    Transaction {
        txn: BinderTransactionData,
        buffers_size: u64,
        pre_idx: usize,
    },
    Reply {
        txn: BinderTransactionData,
        buffers_size: u64,
        pre_idx: usize,
    },
    FreeBuffer(u64),
    IncRefs(u32),
    Acquire(u32),
    Release(u32),
    DecRefs(u32),
    EnterLooper,
    ExitLooper,
    DeadBinderDone(u64),
    RequestDeath(BinderHandleCookie),
    ClearDeath(BinderHandleCookie),
}

fn parse_and_precopy_write_buf(
    rt: &mut KernelSyscallRuntime,
    write_buf: &[u8],
) -> Result<(Vec<ParsedBinderCmd>, Vec<PreCopiedTxn>, usize), Errno> {
    let mut cmds = Vec::new();
    let mut pres = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= write_buf.len() {
        let Some(cmd) = read_u32_le(write_buf, &mut pos) else {
            break;
        };
        match cmd {
            BC_TRANSACTION => {
                let sz = core::mem::size_of::<BinderTransactionData>();
                let Some(txn) = read_pod_le::<BinderTransactionData>(write_buf, pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                let pre = match precopy_binder_txn(rt, &txn) {
                    Ok(p) => p,
                    Err(e) => {
                        drop_unused_duped_fds(rt, &mut pres);
                        return Err(e);
                    }
                };
                let pre_idx = pres.len();
                pres.push(pre);
                cmds.push(ParsedBinderCmd::Transaction {
                    txn,
                    buffers_size: 0,
                    pre_idx,
                });
            }
            BC_TRANSACTION_SG => {
                let sz = core::mem::size_of::<BinderTransactionDataSg>();
                let Some(sg) = read_pod_le::<BinderTransactionDataSg>(write_buf, pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                let pre = match precopy_binder_txn(rt, &sg.transaction_data) {
                    Ok(p) => p,
                    Err(e) => {
                        drop_unused_duped_fds(rt, &mut pres);
                        return Err(e);
                    }
                };
                let pre_idx = pres.len();
                pres.push(pre);
                cmds.push(ParsedBinderCmd::Transaction {
                    txn: sg.transaction_data,
                    buffers_size: sg.buffers_size,
                    pre_idx,
                });
            }
            BC_REPLY => {
                let sz = core::mem::size_of::<BinderTransactionData>();
                let Some(txn) = read_pod_le::<BinderTransactionData>(write_buf, pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                let pre = match precopy_binder_txn(rt, &txn) {
                    Ok(p) => p,
                    Err(e) => {
                        drop_unused_duped_fds(rt, &mut pres);
                        return Err(e);
                    }
                };
                let pre_idx = pres.len();
                pres.push(pre);
                cmds.push(ParsedBinderCmd::Reply {
                    txn,
                    buffers_size: 0,
                    pre_idx,
                });
            }
            BC_REPLY_SG => {
                let sz = core::mem::size_of::<BinderTransactionDataSg>();
                let Some(sg) = read_pod_le::<BinderTransactionDataSg>(write_buf, pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                let pre = match precopy_binder_txn(rt, &sg.transaction_data) {
                    Ok(p) => p,
                    Err(e) => {
                        drop_unused_duped_fds(rt, &mut pres);
                        return Err(e);
                    }
                };
                let pre_idx = pres.len();
                pres.push(pre);
                cmds.push(ParsedBinderCmd::Reply {
                    txn: sg.transaction_data,
                    buffers_size: sg.buffers_size,
                    pre_idx,
                });
            }
            BC_FREE_BUFFER => {
                let Some(ptr) = read_u64_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::FreeBuffer(ptr));
            }
            BC_INCREFS => {
                let Some(h) = read_u32_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::IncRefs(h));
            }
            BC_ACQUIRE => {
                let Some(h) = read_u32_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::Acquire(h));
            }
            BC_RELEASE => {
                let Some(h) = read_u32_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::Release(h));
            }
            BC_DECREFS => {
                let Some(h) = read_u32_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::DecRefs(h));
            }
            BC_ENTER_LOOPER | BC_REGISTER_LOOPER => cmds.push(ParsedBinderCmd::EnterLooper),
            BC_EXIT_LOOPER => cmds.push(ParsedBinderCmd::ExitLooper),
            BC_DEAD_BINDER_DONE => {
                let Some(cookie) = read_u64_le(write_buf, &mut pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                cmds.push(ParsedBinderCmd::DeadBinderDone(cookie));
            }
            BC_REQUEST_DEATH_NOTIFICATION => {
                let sz = core::mem::size_of::<BinderHandleCookie>();
                let Some(hc) = read_pod_le::<BinderHandleCookie>(write_buf, pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                cmds.push(ParsedBinderCmd::RequestDeath(hc));
            }
            BC_CLEAR_DEATH_NOTIFICATION => {
                let sz = core::mem::size_of::<BinderHandleCookie>();
                let Some(hc) = read_pod_le::<BinderHandleCookie>(write_buf, pos) else {
                    drop_unused_duped_fds(rt, &mut pres);
                    return Err(Errno::EINVAL);
                };
                pos += sz;
                cmds.push(ParsedBinderCmd::ClearDeath(hc));
            }
            _ => {
                drop_unused_duped_fds(rt, &mut pres);
                return Err(Errno::EINVAL);
            }
        }
    }
    Ok((cmds, pres, pos))
}

/// Drop the transactions and replies that the policy refuses, before the
/// driver sees them. The sender is told with `BR_FAILED_REPLY`.
fn mac_binder_filter(
    rt: &mut KernelSyscallRuntime,
    instance_id: u32,
    cmds: Vec<ParsedBinderCmd>,
    pres: &[PreCopiedTxn],
    wakes: &mut Vec<u64>,
) -> Result<Vec<ParsedBinderCmd>, Errno> {
    if !rt.mac_active() {
        return Ok(cmds);
    }
    let pid = rt.pid as i32;
    let mut allowed = Vec::with_capacity(cmds.len());
    for cmd in cmds {
        let (target, pre_idx, reply) = match &cmd {
            ParsedBinderCmd::Transaction { txn, pre_idx, .. } => (
                with_binder_ctx(instance_id, |ctx| {
                    ctx.resolve_handle(pid, txn.target as u32)
                        .ok()
                        .map(|node| node.owner_pid)
                })?,
                *pre_idx,
                false,
            ),
            ParsedBinderCmd::Reply { pre_idx, .. } => (
                with_binder_ctx(instance_id, |ctx| {
                    ctx.proc_state(pid).and_then(|p| p.peek_reply_waiter())
                })?,
                *pre_idx,
                true,
            ),
            _ => {
                allowed.push(cmd);
                continue;
            }
        };
        // Without a target the driver reports its own error.
        let Some(target) = target else {
            allowed.push(cmd);
            continue;
        };
        let target = crate::vfs::procfs::task_sid(&alloc::format!("{target}"))
            .unwrap_or_else(|| rt.or_kernel(0));
        let pre = &pres[pre_idx];
        let transfer = pre.offsets_bytes.chunks_exact(8).any(|offset| {
            let offset = u64::from_le_bytes(offset.try_into().unwrap_or_default());
            read_pod_le::<BinderObjectHeader>(&pre.data_bytes, offset as usize)
                .is_some_and(|header| header.obj_type != BINDER_TYPE_FD)
        });
        let fds: Vec<i32> = pre.duped_fds.iter().map(|&(source, _, _)| source).collect();
        match rt.mac_binder_transaction(target, !reply, transfer, &fds) {
            Ok(()) => allowed.push(cmd),
            Err(_) => {
                let waiter = with_binder_ctx(instance_id, |ctx| {
                    ctx.fail_command(pid, reply).map_err(binder_to_errno)
                })??;
                wakes.extend(waiter);
            }
        }
    }
    Ok(allowed)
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
    let kind = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    // Descriptor flags are not an operation on the file itself.
    if !matches!(cmd, FIOCLEX | FIONCLEX) {
        rt.mac_fd(fd, &["ioctl"])?;
    }
    match kind {
        FdKind::Binder { instance_id, .. } => {
            let pid = rt.pid as i32;
            let euid = rt.cred.euid;
            let tid = rt.tid;
            match cmd {
                BINDER_VERSION => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let ver: BinderVersion =
                        with_binder_ctx(instance_id, |ctx| ctx.protocol_version())?;
                    uaccess::write_user_val(arg, ver)?;
                    Ok(0)
                }
                BINDER_SET_MAX_THREADS => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let max: u32 = uaccess::read_user_val(arg)?;
                    with_binder_ctx(instance_id, |ctx| {
                        ctx.set_max_threads(max).map_err(binder_to_errno)
                    })??;
                    Ok(0)
                }
                BINDER_SET_CONTEXT_MGR => {
                    // Android passes literal integer 0 (not a pointer) for BINDER_SET_CONTEXT_MGR.
                    rt.mac_binder_context_mgr()?;
                    with_binder_ctx(instance_id, |ctx| {
                        ctx.set_context_mgr(pid, 0).map_err(binder_to_errno)
                    })??;
                    Ok(0)
                }
                BINDER_SET_CONTEXT_MGR_EXT => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let fbo: FlatBinderObject = uaccess::read_user_val(arg)?;
                    rt.mac_binder_context_mgr()?;
                    with_binder_ctx(instance_id, |ctx| {
                        ctx.set_context_mgr(pid, fbo.flags).map_err(binder_to_errno)
                    })??;
                    Ok(0)
                }
                BINDER_THREAD_EXIT => {
                    with_binder_ctx(instance_id, |ctx| {
                        let _ = ctx.remove_thread(pid, tid);
                    })?;
                    Ok(0)
                }
                BINDER_FREEZE => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let info: BinderFreezeInfo = uaccess::read_user_val(arg)?;
                    rt.binder_freeze(instance_id, info)?;
                    Ok(0)
                }
                BINDER_GET_FROZEN_INFO => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let info: BinderFrozenStatusInfo = uaccess::read_user_val(arg)?;
                    let status = rt.binder_get_frozen_info(instance_id, info.pid)?;
                    uaccess::write_user_val(arg, status)?;
                    Ok(0)
                }
                BINDER_CTL_ADD => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let mut dev: BinderfsDevice = uaccess::read_user_val(arg)?;
                    let _id = binder_ctl_add_global(&mut dev)?;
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

                    // Pre-copy sender payloads & pre-dup FDs outside `BINDER_GLOBAL`.
                    let (cmds, mut pres, wconsumed) = parse_and_precopy_write_buf(rt, &write_buf)?;
                    let mut wakes: Vec<u64> = Vec::new();
                    let mut should_block = false;

                    let cmds = mac_binder_filter(rt, instance_id, cmds, &pres, &mut wakes)?;

                    let exec_res = with_binder_ctx(instance_id, |ctx| {
                        for c in cmds {
                            match c {
                                ParsedBinderCmd::Transaction {
                                    txn,
                                    buffers_size,
                                    pre_idx,
                                } => {
                                    let pre = &mut pres[pre_idx];
                                    let data_addr = pre.data_addr;
                                    let data_bytes = pre.data_bytes.as_slice();
                                    let offsets_addr = pre.offsets_addr;
                                    let offsets_bytes = pre.offsets_bytes.as_slice();
                                    let duped_fds = pre.duped_fds.as_mut_slice();
                                    let (_, wake) = ctx
                                        .send_transaction_with_arena(
                                            pid,
                                            euid,
                                            txn,
                                            buffers_size,
                                            |addr, dst| {
                                                read_precopied(
                                                    data_addr,
                                                    data_bytes,
                                                    offsets_addr,
                                                    offsets_bytes,
                                                    addr,
                                                    dst,
                                                )
                                            },
                                            copy_to_phys_page,
                                            copy_from_phys_page,
                                            |_from, src_fd| take_duped_fd(duped_fds, src_fd),
                                        )
                                        .map_err(binder_to_errno)?;
                                    if let Some(wtid) = wake {
                                        wakes.push(wtid);
                                    }
                                }
                                ParsedBinderCmd::Reply {
                                    txn,
                                    buffers_size,
                                    pre_idx,
                                } => {
                                    let pre = &mut pres[pre_idx];
                                    let data_addr = pre.data_addr;
                                    let data_bytes = pre.data_bytes.as_slice();
                                    let offsets_addr = pre.offsets_addr;
                                    let offsets_bytes = pre.offsets_bytes.as_slice();
                                    let duped_fds = pre.duped_fds.as_mut_slice();
                                    let (_, wake) = ctx
                                        .send_reply_with_arena(
                                            pid,
                                            euid,
                                            txn,
                                            buffers_size,
                                            |addr, dst| {
                                                read_precopied(
                                                    data_addr,
                                                    data_bytes,
                                                    offsets_addr,
                                                    offsets_bytes,
                                                    addr,
                                                    dst,
                                                )
                                            },
                                            copy_to_phys_page,
                                            copy_from_phys_page,
                                            |_from, src_fd| take_duped_fd(duped_fds, src_fd),
                                        )
                                        .map_err(binder_to_errno)?;
                                    if let Some(wtid) = wake {
                                        wakes.push(wtid);
                                    }
                                }
                                ParsedBinderCmd::FreeBuffer(ptr) => {
                                    let has_tracked = ctx
                                        .proc_state(pid)
                                        .is_some_and(|p| p.find_allocation(ptr).is_some());
                                    if has_tracked {
                                        let _ = ctx
                                            .free_proc_buffer_with_zero(pid, ptr, zero_phys_range)
                                            .map_err(binder_to_errno)?;
                                    } else if let Some(p) = ctx.proc_state_mut(pid) {
                                        p.freed_buffers = p.freed_buffers.saturating_add(1);
                                    }
                                }
                                ParsedBinderCmd::IncRefs(h) => {
                                    ctx.inc_ref(pid, h, false).map_err(binder_to_errno)?;
                                }
                                ParsedBinderCmd::Acquire(h) => {
                                    ctx.inc_ref(pid, h, true).map_err(binder_to_errno)?;
                                }
                                ParsedBinderCmd::Release(h) => {
                                    ctx.dec_ref(pid, h, true).map_err(binder_to_errno)?;
                                }
                                ParsedBinderCmd::DecRefs(h) => {
                                    ctx.dec_ref(pid, h, false).map_err(binder_to_errno)?;
                                }
                                ParsedBinderCmd::EnterLooper => {
                                    if let Some(p) = ctx.proc_state_mut(pid) {
                                        p.looper_threads = p.looper_threads.saturating_add(1);
                                    }
                                }
                                ParsedBinderCmd::ExitLooper => {
                                    if let Some(p) = ctx.proc_state_mut(pid) {
                                        p.looper_threads = p.looper_threads.saturating_sub(1);
                                    }
                                }
                                ParsedBinderCmd::DeadBinderDone(cookie) => {
                                    if let Some(p) = ctx.proc_state_mut(pid) {
                                        p.ack_death(cookie);
                                    }
                                }
                                ParsedBinderCmd::RequestDeath(hc) => {
                                    ctx.request_death_notification(pid, hc.handle, hc.cookie)
                                        .map_err(binder_to_errno)?;
                                }
                                ParsedBinderCmd::ClearDeath(hc) => {
                                    if let Some(wtid) = ctx
                                        .clear_death_notification_with_wake(
                                            pid, hc.handle, hc.cookie,
                                        )
                                        .map_err(binder_to_errno)?
                                    {
                                        wakes.push(wtid);
                                    }
                                }
                            }
                        }
                        let (_, rconsumed) = if !read_buf.is_empty() {
                            ctx.process_write_read(pid, &[], &mut read_buf)
                                .map_err(binder_to_errno)?
                        } else {
                            (0, 0)
                        };
                        if !read_buf.is_empty() && rconsumed == 0 && !ctx.has_pending_work(pid) {
                            ctx.set_waiter(pid, Some(tid));
                            should_block = true;
                        }
                        Ok(rconsumed)
                    });

                    // Drop any unused pre-duplicated FDs and wake target waiters OUTSIDE `BINDER_GLOBAL`.
                    drop_unused_duped_fds(rt, &mut pres);
                    for wtid in wakes {
                        let _ = wake_binder_waiters(instance_id, wtid);
                    }

                    let rconsumed = exec_res??;
                    if !read_buf.is_empty() && rconsumed == 0 && should_block && rt.unwind_on_exit {
                        if crate::signal::has_unmasked_pending(rt) {
                            let _ = with_binder_ctx(instance_id, |ctx| {
                                ctx.set_waiter(pid, None);
                            });
                            return Err(Errno::EINTR);
                        }
                        request_block(WaitRequest {
                            reason: WaitReason::Binder { instance_id },
                            deadline_ns: None,
                        });
                    } else if should_block && !rt.unwind_on_exit {
                        let _ = with_binder_ctx(instance_id, |ctx| {
                            ctx.set_waiter(pid, None);
                        });
                    }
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
                if rt.cred.euid != 0 {
                    return Err(Errno::EPERM);
                }
                Ok(crate::file::ASHMEM.lock().purge_all_with(pmm_free_frame))
            }
            ASHMEM_SET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let len = uaccess::copy_cstr_bytes_from_user(arg, &mut buf)?;
                crate::file::ASHMEM
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Name(&buf[..len]))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let ret = crate::file::ASHMEM
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::NameOut(&mut buf))
                    .map_err(ashmem_to_errno)?;
                uaccess::copy_to_user(arg, &buf)?;
                Ok(ret as usize)
            }
            ASHMEM_SET_SIZE => {
                // Android passes size by value in `arg`, not as a pointer.
                crate::file::ASHMEM
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Size(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_SIZE => crate::file::ASHMEM
                .lock()
                .ioctl(id, cmd, &mut AshmemIoctlArg::None)
                .map(|v| v as usize)
                .map_err(ashmem_to_errno),
            ASHMEM_SET_PROT_MASK => {
                // Android passes protection mask by value in `arg`, not as a pointer.
                crate::file::ASHMEM
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::ProtMask(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_PROT_MASK => crate::file::ASHMEM
                .lock()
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
                crate::file::ASHMEM
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Pin(pin))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            _ => Err(Errno::ENOTTY),
        },
        FdKind::VfsFile { path, .. } => {
            if rt.is_console_node(&path) {
                return rt.tty_ioctl(fd, cmd, arg);
            }
            match cmd {
                FIOCLEX => {
                    if let Some(Some(entry)) = rt.files.lock().fds.get_mut(fd as usize) {
                        entry.fd_flags |= FD_CLOEXEC;
                    }
                    Ok(0)
                }
                FIONCLEX => {
                    if let Some(Some(entry)) = rt.files.lock().fds.get_mut(fd as usize) {
                        entry.fd_flags &= !FD_CLOEXEC;
                    }
                    Ok(0)
                }
                FIONBIO => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let on: i32 = uaccess::read_user_val(arg)?;
                    if let Some(Some(entry)) = rt.files.lock().fds.get_mut(fd as usize) {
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
                if let Some(Some(entry)) = rt.files.lock().fds.get_mut(fd as usize) {
                    entry.fd_flags |= FD_CLOEXEC;
                }
                Ok(0)
            }
            FIONCLEX => {
                if let Some(Some(entry)) = rt.files.lock().fds.get_mut(fd as usize) {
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
                let kind_copy = if let Some(Some(entry)) = rt.files.lock().fds.get_mut(fd as usize) {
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
                        let _ = crate::af_unix::UNIX_SOCKS.lock().set_nonblock(id, nb);
                    }
                    Some(FdKind::NetlinkSock { id }) => {
                        let _ = crate::socket::NETLINK_SOCKS.lock().set_nonblock(id, nb);
                    }
                    Some(FdKind::InetSock { id }) => {
                        let _ = crate::socket::INET_SOCKS.lock().set_nonblock(id, nb);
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
