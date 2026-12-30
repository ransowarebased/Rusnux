use super::ashmem_to_errno;
use super::file::{FdEntry, FdKind};
use super::mmap::{copy_from_phys_page, copy_to_phys_page, zero_phys_page};
use super::namespace::vfs_to_errno;
use super::{
    signal, task, uaccess, KernelSyscallRuntime, ECHO, ICANON, ICRNL, MAX_ASHMEM_BACKING_SIZE,
    O_APPEND, O_NONBLOCK, SEEK_CUR, SEEK_END, SEEK_SET,
};
use crate::console;
use crate::mm::pmm::pmm_alloc_frame_reclaim;
use alloc::vec::Vec;
use core::mem::size_of;
use rusnux_arch_aarch64::usermode;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::IoVec;

fn wake_pipe_sched(_rt: &mut KernelSyscallRuntime, id: usize, write: bool) {
    let _ = crate::task::SCHEDULER.lock().wake_matching(
        |t| matches!(t.wait_reason, task::WaitReason::Pipe { id: wid, write: ww } if wid == id && ww == write),
    );
}

fn maybe_block_pipe(rt: &mut KernelSyscallRuntime, fd: i32, id: usize, write: bool) -> Errno {
    let nonblock = rt
        .files
        .lock()
        .fds
        .get(fd as usize)
        .and_then(Option::as_ref)
        .is_some_and(|e| (e.status_flags & O_NONBLOCK) != 0);
    // SVC defers the EL0 unwind while holding the runtime lock. A runnable
    // peer can still fill or drain this pipe while the caller sleeps.
    if nonblock || (!rt.unwind_on_exit && !task::has_other_runnable_task(rt.tid)) {
        return Errno::EAGAIN;
    }
    if signal::has_unmasked_pending(rt) {
        return Errno::EINTR;
    }
    let reason = task::WaitReason::Pipe { id, write };
    let _ = crate::task::SCHEDULER.lock().block_task_with(rt.tid, reason, None);
    task::request_block(task::WaitRequest {
        reason,
        deadline_ns: None,
    });
    Errno::EAGAIN
}

pub(super) fn sys_write(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    buf: usize,
    count: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if buf == 0 && count > 0 {
        return Err(Errno::EFAULT);
    }
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    let append = rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref)
        .is_some_and(|e| e.status_flags & O_APPEND != 0);
    rt.mac_fd(fd, &[if append { "append" } else { "write" }])?;
    let kind = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    if matches!(kind, FdKind::Ext4File { .. }) {
        return Err(Errno::EROFS);
    }
    if let FdKind::EventFd { id } = &kind {
        if count < size_of::<u64>() {
            return Err(Errno::EINVAL);
        }
        let val: u64 = uaccess::read_user_val(buf)?;
        if val == u64::MAX {
            return Err(Errno::EINVAL);
        }
        let mut eventfds = crate::eventfd::EVENTFDS.lock();
        let slot = eventfds
            .slots
            .get_mut(*id)
            .and_then(Option::as_mut)
            .ok_or(Errno::EBADF)?;
        slot.counter = slot.counter.checked_add(val).ok_or(Errno::EAGAIN)?;
        return Ok(size_of::<u64>());
    }
    if matches!(kind, FdKind::NetlinkSock { .. } | FdKind::InetSock { .. }) {
        return rt.sys_sendto(fd, buf, count, 0, 0, 0);
    }
    if let FdKind::SelinuxNode { name, .. } = &kind {
        return rt.write_selinux_node(fd, name, buf, count);
    }
    if let FdKind::ProcAttr { pid, attr, .. } = kind {
        return rt.write_proc_attr(pid, attr, buf, count);
    }
    if !matches!(
        kind,
        FdKind::Stdout
            | FdKind::Stderr
            | FdKind::VfsFile { .. }
            | FdKind::PipeWrite { .. }
            | FdKind::Memfd { .. }
            | FdKind::UnixSock { .. }
            | FdKind::Ashmem { .. }
    ) {
        return Err(Errno::EINVAL);
    }
    if count == 0 {
        return Ok(0);
    }
    uaccess::validate_user_range(buf, count, false)?;
    let mut stack_buf = [0u8; 256];
    let mut heap_buf = if count > stack_buf.len() {
        alloc::vec![0u8; count.min(4096)]
    } else {
        Vec::new()
    };
    let mut total = 0usize;
    while total < count {
        let chunk: &mut [u8] = if heap_buf.is_empty() {
            let take = (count - total).min(stack_buf.len());
            &mut stack_buf[..take]
        } else {
            let take = (count - total).min(heap_buf.len());
            &mut heap_buf[..take]
        };
        uaccess::copy_from_user(buf + total, chunk)?;
        let res = match &kind {
            FdKind::Stdout | FdKind::Stderr => {
                if let Ok(s) = core::str::from_utf8(chunk) {
                    console::write_str(s);
                } else {
                    for &b in chunk.iter() {
                        console::write_byte(b);
                    }
                }
                Ok(chunk.len())
            }
            FdKind::VfsFile { path, .. } => {
                let (mut off, status_flags) = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref())
                {
                    Some(FdEntry {
                        kind: FdKind::VfsFile { offset, .. },
                        status_flags,
                        ..
                    }) => (*offset, *status_flags),
                    _ => return Err(Errno::EBADF),
                };
                let vfs = rt.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                if (status_flags & O_APPEND) != 0 {
                    if let Ok(st) = vfs.stat(path) {
                        off = st.size;
                    }
                }
                let n = vfs.write(path, off, chunk).map_err(vfs_to_errno)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::VfsFile { offset: o, .. },
                    ..
                })) = rt.files.lock().fds.get_mut(fd as usize)
                {
                    *o = off.saturating_add(n as u64);
                }
                Ok(n)
            }
            FdKind::PipeWrite { id } => {
                let n = crate::pipe::pipe_write(*id, chunk)?;
                if n > 0 {
                    wake_pipe_sched(rt, *id, false);
                }
                Ok(n)
            }
            FdKind::Memfd { id, .. } => {
                let off = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
                    Some(FdEntry {
                        kind: FdKind::Memfd { offset, .. },
                        ..
                    }) => *offset,
                    _ => return Err(Errno::EBADF),
                };
                let n = crate::memfd::MEMFDS.lock().write(*id, off, chunk)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::Memfd { offset: o, .. },
                    ..
                })) = rt.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n);
                }
                Ok(n)
            }
            FdKind::Ashmem { id, .. } => {
                let off = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
                    Some(FdEntry {
                        kind: FdKind::Ashmem { offset, .. },
                        ..
                    }) => *offset,
                    _ => return Err(Errno::EBADF),
                };
                let n = {
                    let mut ashmem = crate::file::ASHMEM.lock();
                    let entry = ashmem.get_mut(*id).ok_or(Errno::EBADF)?;
                    let region_size = entry.region.size();
                    if region_size == 0 || off >= region_size {
                        return Err(Errno::EINVAL);
                    }
                    let cap = region_size.min(MAX_ASHMEM_BACKING_SIZE);
                    if off >= cap {
                        return Err(Errno::ENOSPC);
                    }
                    let max_n = chunk.len().min(cap - off);
                    entry
                        .write_at(
                            off,
                            &chunk[..max_n],
                            pmm_alloc_frame_reclaim,
                            zero_phys_page,
                            copy_to_phys_page,
                        )
                        .map_err(ashmem_to_errno)?
                };
                if let Some(Some(FdEntry {
                    kind: FdKind::Ashmem { offset: o, .. },
                    ..
                })) = rt.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n);
                }
                Ok(n)
            }
            FdKind::UnixSock { id } => crate::af_unix::UNIX_SOCKS.lock().send(*id, chunk),
            _ => Err(Errno::EINVAL),
        };
        match res {
            Ok(n) => {
                total += n;
                if n < chunk.len()
                    || (crate::tty_io::TTY.lock().serial_shell && matches!(kind, FdKind::Stdin))
                {
                    break;
                }
            }
            Err(e) => {
                if total > 0 {
                    return Ok(total);
                }
                if e == Errno::EAGAIN {
                    if let FdKind::PipeWrite { id } = kind {
                        return Err(maybe_block_pipe(rt, fd, id, true));
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(total)
}

pub(super) fn sys_read(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    buf: usize,
    count: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if buf == 0 && count > 0 {
        return Err(Errno::EFAULT);
    }
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    rt.mac_fd(fd, &["read"])?;
    let kind = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    if let FdKind::EventFd { id } = &kind {
        if count < size_of::<u64>() {
            return Err(Errno::EINVAL);
        }
        let mut eventfds = crate::eventfd::EVENTFDS.lock();
        let slot = eventfds
            .slots
            .get_mut(*id)
            .and_then(Option::as_mut)
            .ok_or(Errno::EBADF)?;
        if slot.counter == 0 {
            return Err(Errno::EAGAIN);
        }
        let out = if slot.semaphore {
            slot.counter -= 1;
            1u64
        } else {
            let v = slot.counter;
            slot.counter = 0;
            v
        };
        drop(eventfds);
        uaccess::write_user_val(buf, out)?;
        return Ok(size_of::<u64>());
    }
    if matches!(kind, FdKind::NetlinkSock { .. } | FdKind::InetSock { .. }) {
        return rt.sys_recvfrom(fd, buf, count, 0, 0, 0);
    }
    if let FdKind::ProcAttr { pid, attr, offset } = kind {
        return rt.read_proc_attr(fd, pid, attr, offset, buf, count);
    }
    if let FdKind::SelinuxNode { name, offset, reply } = &kind {
        if count == 0 {
            return Ok(0);
        }
        uaccess::validate_user_range(buf, count, true)?;
        let data = rt.selinuxfs_contents(name, reply)?;
        let node_len = data.len();
        if *offset >= node_len {
            return Ok(0);
        }
        let n = count.min(node_len - *offset);
        uaccess::copy_to_user(buf, &data[*offset..*offset + n])?;
        if let Some(Some(FdEntry {
            kind: FdKind::SelinuxNode { offset: o, .. },
            ..
        })) = rt.files.lock().fds.get_mut(fd as usize)
        {
            *o = o.saturating_add(n);
        }
        return Ok(n);
    }
    if !matches!(
        kind,
        FdKind::Stdin
            | FdKind::VfsFile { .. }
            | FdKind::PipeRead { .. }
            | FdKind::Memfd { .. }
            | FdKind::UnixSock { .. }
            | FdKind::Ashmem { .. }
            | FdKind::Ext4File { .. }
    ) {
        return Err(Errno::EINVAL);
    }
    if count == 0 {
        return Ok(0);
    }
    uaccess::validate_user_range(buf, count, true)?;
    let mut stack_buf = [0u8; 256];
    let mut heap_buf = if count > stack_buf.len() {
        alloc::vec![0u8; count.min(4096)]
    } else {
        Vec::new()
    };
    let mut total = 0usize;
    while total < count {
        let chunk: &mut [u8] = if heap_buf.is_empty() {
            let take = (count - total).min(stack_buf.len());
            &mut stack_buf[..take]
        } else {
            let take = (count - total).min(heap_buf.len());
            &mut heap_buf[..take]
        };
        let res = match &kind {
            FdKind::Stdin => {
                let (icanon, echo, icrnl, serial_shell) = {
                    let tty = crate::tty_io::TTY.lock();
                    (
                        (tty.termios.c_lflag & ICANON) != 0,
                        (tty.termios.c_lflag & ECHO) != 0,
                        (tty.termios.c_iflag & ICRNL) != 0,
                        tty.serial_shell,
                    )
                };
                let mut n = 0usize;
                while n < chunk.len() {
                    if let Some(b) = rt.stdin_next_byte() {
                        if serial_shell {
                            if !icanon {
                                let out = if icrnl && b == 13 { 10 } else { b };
                                if echo {
                                    console::write_byte(out);
                                }
                                chunk[n] = out;
                                n += 1;
                                // Return immediately in raw/non-canonical mode once >=1 byte is read
                                // unless more bytes are already queued in UART FIFO.
                                let mut tty = crate::tty_io::TTY.lock();
                                if tty.stdin_peek.is_none() {
                                    if let Some(next) = console::read_byte() {
                                        tty.stdin_peek = Some(next);
                                    } else {
                                        break;
                                    }
                                }
                                continue;
                            }
                            match b {
                                4 => break,
                                8 | 127 => {
                                    if n > 0 {
                                        n -= 1;
                                        if echo {
                                            console::write_str("\x08 \x08");
                                        }
                                    }
                                    continue;
                                }
                                13 | 10 => {
                                    if echo {
                                        console::write_str("\n");
                                    }
                                }
                                32..=126 => {
                                    if echo {
                                        console::write_byte(b);
                                    }
                                }
                                _ => (),
                            }
                        }
                        chunk[n] = if serial_shell && icrnl && b == 13 {
                            10
                        } else {
                            b
                        };
                        n += 1;
                        if serial_shell && (b == 10 || b == 13) {
                            break;
                        }
                    } else if usermode::is_user_mode_active() && serial_shell {
                        if n > 0 && !icanon {
                            break;
                        }
                        core::hint::spin_loop();
                    } else {
                        break;
                    }
                }
                Ok(n)
            }
            FdKind::VfsFile { path, .. } => {
                let off = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
                    Some(FdEntry {
                        kind: FdKind::VfsFile { offset, .. },
                        ..
                    }) => *offset,
                    _ => return Err(Errno::EBADF),
                };
                let vfs = rt.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                let n = vfs.read(path, off, chunk).map_err(vfs_to_errno)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::VfsFile { offset: o, .. },
                    ..
                })) = rt.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n as u64);
                }
                Ok(n)
            }
            FdKind::PipeRead { id } => {
                let n = crate::pipe::pipe_read(*id, chunk)?;
                if n > 0 {
                    wake_pipe_sched(rt, *id, true);
                }
                Ok(n)
            }
            FdKind::Memfd { id, .. } => {
                let off = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
                    Some(FdEntry {
                        kind: FdKind::Memfd { offset, .. },
                        ..
                    }) => *offset,
                    _ => return Err(Errno::EBADF),
                };
                let n = crate::memfd::MEMFDS.lock().read(*id, off, chunk)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::Memfd { offset: o, .. },
                    ..
                })) = rt.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n);
                }
                Ok(n)
            }
            FdKind::Ashmem { id, .. } => {
                let off = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
                    Some(FdEntry {
                        kind: FdKind::Ashmem { offset, .. },
                        ..
                    }) => *offset,
                    _ => return Err(Errno::EBADF),
                };
                let n = crate::file::ASHMEM
                    .lock()
                    .get(*id)
                    .ok_or(Errno::EBADF)?
                    .read_at(off, chunk, copy_from_phys_page)
                    .map_err(ashmem_to_errno)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::Ashmem { offset: o, .. },
                    ..
                })) = rt.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n);
                }
                Ok(n)
            }
            FdKind::Ext4File { path, .. } => {
                let off = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
                    Some(FdEntry {
                        kind: FdKind::Ext4File { offset, .. },
                        ..
                    }) => *offset,
                    _ => return Err(Errno::EBADF),
                };
                let n = crate::ext4_file::RO_FS
                    .lock()
                    .as_mut()
                    .ok_or(Errno::ENOENT)?
                    .read_at(path, off, chunk)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::Ext4File { offset: o, .. },
                    ..
                })) = rt.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n as u64);
                }
                Ok(n)
            }
            FdKind::UnixSock { id } => crate::af_unix::UNIX_SOCKS.lock().recv(*id, chunk),
            _ => Err(Errno::EINVAL),
        };
        match res {
            Ok(n) => {
                if n > 0 {
                    uaccess::copy_to_user(buf + total, &chunk[..n])?;
                }
                total += n;
                if n < chunk.len()
                    || (crate::tty_io::TTY.lock().serial_shell && matches!(kind, FdKind::Stdin))
                {
                    break;
                }
            }
            Err(e) => {
                if total > 0 {
                    return Ok(total);
                }
                if e == Errno::EAGAIN {
                    if let FdKind::PipeRead { id } = kind {
                        return Err(maybe_block_pipe(rt, fd, id, false));
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(total)
}

pub(super) fn sys_lseek(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    offset: isize,
    whence: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    let kind = match rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    match &kind {
        FdKind::Memfd { id, offset: cur } => {
            let size = crate::memfd::MEMFDS.lock().size(*id)? as isize;
            let base = match whence {
                SEEK_SET => 0,
                SEEK_CUR => *cur as isize,
                SEEK_END => size,
                _ => return Err(Errno::EINVAL),
            };
            let next = base.checked_add(offset).ok_or(Errno::EINVAL)?;
            if next < 0 {
                return Err(Errno::EINVAL);
            }
            if let Some(Some(FdEntry {
                kind: FdKind::Memfd { offset: o, .. },
                ..
            })) = rt.files.lock().fds.get_mut(fd as usize)
            {
                *o = next as usize;
            }
            Ok(next as usize)
        }
        FdKind::VfsFile { path, offset: cur } => {
            let base = match whence {
                SEEK_SET => 0isize,
                SEEK_CUR => *cur as isize,
                SEEK_END => {
                    let vfs = rt.vfs.as_ref().ok_or(Errno::ENOENT)?;
                    vfs.stat(path).map_err(vfs_to_errno)?.size as isize
                }
                _ => return Err(Errno::EINVAL),
            };
            let next = base.checked_add(offset).ok_or(Errno::EINVAL)?;
            if next < 0 {
                return Err(Errno::EINVAL);
            }
            if let Some(Some(FdEntry {
                kind: FdKind::VfsFile { offset: o, .. },
                ..
            })) = rt.files.lock().fds.get_mut(fd as usize)
            {
                *o = next as u64;
            }
            Ok(next as usize)
        }
        FdKind::PipeRead { .. }
        | FdKind::PipeWrite { .. }
        | FdKind::UnixSock { .. }
        | FdKind::Binder { .. } => Err(Errno::ESPIPE),
        FdKind::Ashmem { id, offset: cur } => {
            let size = crate::file::ASHMEM.lock().get(*id).ok_or(Errno::EBADF)?.region.size() as isize;
            let base = match whence {
                SEEK_SET => 0,
                SEEK_CUR => *cur as isize,
                SEEK_END => size,
                _ => return Err(Errno::EINVAL),
            };
            let next = base.checked_add(offset).ok_or(Errno::EINVAL)?;
            if next < 0 {
                return Err(Errno::EINVAL);
            }
            if let Some(Some(FdEntry {
                kind: FdKind::Ashmem { offset: o, .. },
                ..
            })) = rt.files.lock().fds.get_mut(fd as usize)
            {
                *o = next as usize;
            }
            Ok(next as usize)
        }
        FdKind::SelinuxNode { name, offset: cur, reply } => {
            let size = rt.selinuxfs_contents(name, reply).map_or(0, |data| data.len()) as isize;
            let base = match whence {
                SEEK_SET => 0,
                SEEK_CUR => *cur as isize,
                SEEK_END => size,
                _ => return Err(Errno::EINVAL),
            };
            let next = base.checked_add(offset).ok_or(Errno::EINVAL)?;
            if next < 0 {
                return Err(Errno::EINVAL);
            }
            if let Some(Some(FdEntry {
                kind: FdKind::SelinuxNode { offset: o, .. },
                ..
            })) = rt.files.lock().fds.get_mut(fd as usize)
            {
                *o = next as usize;
            }
            Ok(next as usize)
        }
        FdKind::Ext4File { path, offset: cur } => {
            let cur_off = *cur;
            let file_path = path.clone();
            let base = match whence {
                SEEK_SET => 0isize,
                SEEK_CUR => cur_off as isize,
                SEEK_END => {
                    let size = crate::ext4_file::RO_FS
                        .lock()
                        .as_mut()
                        .and_then(|fs| fs.stat_size(&file_path))
                        .ok_or(Errno::ENOENT)?;
                    size as isize
                }
                _ => return Err(Errno::EINVAL),
            };
            let next = base.checked_add(offset).ok_or(Errno::EINVAL)?;
            if next < 0 {
                return Err(Errno::EINVAL);
            }
            if let Some(Some(FdEntry {
                kind: FdKind::Ext4File { offset: o, .. },
                ..
            })) = rt.files.lock().fds.get_mut(fd as usize)
            {
                *o = next as u64;
            }
            Ok(next as usize)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub(super) fn sys_writev(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    iov: usize,
    iovcnt: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !(0..=1024).contains(&iovcnt) {
        return Err(Errno::EINVAL);
    }
    if iovcnt == 0 {
        return Ok(0);
    }
    if iov == 0 {
        return Err(Errno::EFAULT);
    }
    let mut total = 0usize;
    for i in 0..(iovcnt as usize) {
        let entry_addr = iov
            .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        let vec: IoVec = uaccess::read_user_val(entry_addr)?;
        if vec.iov_len == 0 {
            continue;
        }
        let n = rt.sys_write(fd, vec.iov_base, vec.iov_len)?;
        total = total.saturating_add(n);
        if n < vec.iov_len {
            break;
        }
    }
    Ok(total)
}

pub(super) fn sys_pread64(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    buf: usize,
    count: usize,
    offset: isize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if offset < 0 {
        return Err(Errno::EINVAL);
    }
    if buf == 0 && count > 0 {
        return Err(Errno::EFAULT);
    }
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    rt.mac_fd(fd, &["read"])?;
    let kind = match rt.files.lock().fds.get(fd as usize).and_then(|s| s.as_ref()) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    if count == 0 {
        return Ok(0);
    }
    uaccess::validate_user_range(buf, count, true)?;
    let off_u64 = offset as u64;
    let mut stack_buf = [0u8; 256];
    let mut heap_buf = if count > stack_buf.len() {
        alloc::vec![0u8; count.min(4096)]
    } else {
        Vec::new()
    };
    let mut total = 0usize;
    while total < count {
        let chunk: &mut [u8] = if heap_buf.is_empty() {
            let take = (count - total).min(stack_buf.len());
            &mut stack_buf[..take]
        } else {
            let take = (count - total).min(heap_buf.len());
            &mut heap_buf[..take]
        };
        let cur_off = off_u64.checked_add(total as u64).ok_or(Errno::EINVAL)?;
        let n = match &kind {
            FdKind::Ext4File { path, .. } => crate::ext4_file::RO_FS
                .lock()
                .as_mut()
                .ok_or(Errno::ENOENT)?
                .read_at(path, cur_off, chunk)?,
            FdKind::Memfd { id, .. } => crate::memfd::MEMFDS.lock().read(*id, cur_off as usize, chunk)?,
            FdKind::VfsFile { path, .. } => {
                let vfs = rt.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                vfs.read(path, cur_off, chunk).map_err(vfs_to_errno)?
            }
            FdKind::PipeRead { .. } | FdKind::PipeWrite { .. } | FdKind::UnixSock { .. } => {
                return Err(Errno::ESPIPE);
            }
            _ => return Err(Errno::EINVAL),
        };
        if n > 0 {
            uaccess::copy_to_user(buf + total, &chunk[..n])?;
        }
        total += n;
        if n < chunk.len() {
            break;
        }
    }
    Ok(total)
}

pub(super) fn sys_readv(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    iov: usize,
    iovcnt: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if !(0..=1024).contains(&iovcnt) {
        return Err(Errno::EINVAL);
    }
    if iovcnt == 0 {
        return Ok(0);
    }
    if iov == 0 {
        return Err(Errno::EFAULT);
    }
    let mut total = 0usize;
    for i in 0..(iovcnt as usize) {
        let entry_addr = iov
            .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        let vec: IoVec = uaccess::read_user_val(entry_addr)?;
        if vec.iov_len == 0 {
            continue;
        }
        let n = rt.sys_read(fd, vec.iov_base, vec.iov_len)?;
        total = total.saturating_add(n);
        if n < vec.iov_len {
            break;
        }
    }
    Ok(total)
}

pub(super) fn sys_pwrite64(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    buf: usize,
    count: usize,
    offset: isize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if offset < 0 {
        return Err(Errno::EINVAL);
    }
    if buf == 0 && count > 0 {
        return Err(Errno::EFAULT);
    }
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    rt.mac_fd(fd, &["write"])?;
    let kind = match rt.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
        Some(entry) => entry.kind.clone(),
        None => return Err(Errno::EBADF),
    };
    if count == 0 {
        return Ok(0);
    }
    uaccess::validate_user_range(buf, count, false)?;
    let off_u64 = offset as u64;
    let mut stack_buf = [0u8; 256];
    let mut total = 0usize;
    while total < count {
        let take = (count - total).min(stack_buf.len());
        let chunk = &mut stack_buf[..take];
        uaccess::copy_from_user(buf + total, chunk)?;
        let cur_off = off_u64.checked_add(total as u64).ok_or(Errno::EINVAL)?;
        let n = match &kind {
            FdKind::Ext4File { .. } => return Err(Errno::EROFS),
            FdKind::Memfd { id, .. } => crate::memfd::MEMFDS.lock().write(*id, cur_off as usize, chunk)?,
            FdKind::VfsFile { path, .. } => {
                let vfs = rt.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                vfs.write(path, cur_off, chunk).map_err(vfs_to_errno)?
            }
            FdKind::PipeRead { .. } | FdKind::PipeWrite { .. } | FdKind::UnixSock { .. } => {
                return Err(Errno::ESPIPE);
            }
            _ => return Err(Errno::EINVAL),
        };
        total += n;
        if n < take {
            break;
        }
    }
    Ok(total)
}

pub(super) fn sys_preadv(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    iov: usize,
    iovcnt: i32,
    offset: isize,
    _flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if offset < -1 || !(0..=1024).contains(&iovcnt) {
        return Err(Errno::EINVAL);
    }
    if offset == -1 {
        return rt.sys_readv(fd, iov, iovcnt);
    }
    if iovcnt == 0 {
        return Ok(0);
    }
    if iov == 0 {
        return Err(Errno::EFAULT);
    }
    let mut cur = offset;
    let mut total = 0usize;
    for i in 0..(iovcnt as usize) {
        let entry_addr = iov
            .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        let vec: IoVec = uaccess::read_user_val(entry_addr)?;
        if vec.iov_len == 0 {
            continue;
        }
        let n = rt.sys_pread64(fd, vec.iov_base, vec.iov_len, cur)?;
        total = total.saturating_add(n);
        cur = cur.saturating_add(n as isize);
        if n < vec.iov_len {
            break;
        }
    }
    Ok(total)
}

pub(super) fn sys_pwritev(
    rt: &mut KernelSyscallRuntime,
    fd: i32,
    iov: usize,
    iovcnt: i32,
    offset: isize,
    _flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if offset < -1 || !(0..=1024).contains(&iovcnt) {
        return Err(Errno::EINVAL);
    }
    if offset == -1 {
        return rt.sys_writev(fd, iov, iovcnt);
    }
    if iovcnt == 0 {
        return Ok(0);
    }
    if iov == 0 {
        return Err(Errno::EFAULT);
    }
    let mut cur = offset;
    let mut total = 0usize;
    for i in 0..(iovcnt as usize) {
        let entry_addr = iov
            .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        let vec: IoVec = uaccess::read_user_val(entry_addr)?;
        if vec.iov_len == 0 {
            continue;
        }
        let n = rt.sys_pwrite64(fd, vec.iov_base, vec.iov_len, cur)?;
        total = total.saturating_add(n);
        cur = cur.saturating_add(n as isize);
        if n < vec.iov_len {
            break;
        }
    }
    Ok(total)
}

pub(super) fn sys_sendfile(
    rt: &mut KernelSyscallRuntime,
    out_fd: i32,
    in_fd: i32,
    offset: usize,
    count: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    rt.copy_between_fds(in_fd, offset, out_fd, 0, count)
}

pub(super) fn sys_copy_file_range(
    rt: &mut KernelSyscallRuntime,
    fd_in: i32,
    off_in: usize,
    fd_out: i32,
    off_out: usize,
    len: usize,
    flags: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    rt.copy_between_fds(fd_in, off_in, fd_out, off_out, len)
}

impl KernelSyscallRuntime {
    pub(super) fn copy_between_fds(
        &mut self,
        in_fd: i32,
        off_in_ptr: usize,
        out_fd: i32,
        off_out_ptr: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        if in_fd < 0 || out_fd < 0 {
            return Err(Errno::EBADF);
        }
        if count == 0 {
            return Ok(0);
        }
        let mut in_off = if off_in_ptr != 0 {
            let v: i64 = uaccess::read_user_val(off_in_ptr)?;
            if v < 0 {
                return Err(Errno::EINVAL);
            }
            Some(v as isize)
        } else {
            None
        };
        let mut out_off = if off_out_ptr != 0 {
            let v: i64 = uaccess::read_user_val(off_out_ptr)?;
            if v < 0 {
                return Err(Errno::EINVAL);
            }
            Some(v as isize)
        } else {
            None
        };
        let mut buf = [0u8; 256];
        let mut total = 0usize;
        while total < count {
            let take = (count - total).min(buf.len());
            let r_res = if let Some(off) = in_off {
                let mut saved = buf;
                let n = self.read_kernel_at(in_fd, off as u64, &mut saved[..take]);
                buf = saved;
                n
            } else {
                self.read_kernel_seq(in_fd, &mut buf[..take])
            };
            let n = match r_res {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    if total > 0 {
                        return Ok(total);
                    }
                    if e == Errno::EAGAIN {
                        let pipe_id = match self.files.lock().fds.get(in_fd as usize).and_then(Option::as_ref) {
                            Some(FdEntry {
                                kind: FdKind::PipeRead { id },
                                ..
                            }) => Some(*id),
                            _ => None,
                        };
                        if let Some(pipe_id) = pipe_id {
                            return Err(maybe_block_pipe(self, in_fd, pipe_id, false));
                        }
                    }
                    return Err(e);
                }
            };
            let w_res = if let Some(off) = out_off {
                self.write_kernel_at(out_fd, off as u64, &buf[..n])
            } else {
                self.write_kernel_seq(out_fd, &buf[..n])
            };
            let written = match w_res {
                Ok(w) => w,
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
            };
            if let Some(ref mut off) = in_off {
                *off = off.saturating_add(written as isize);
            }
            if let Some(ref mut off) = out_off {
                *off = off.saturating_add(written as isize);
            }
            total += written;
            if written < n || n < take {
                break;
            }
        }
        if let Some(off) = in_off {
            uaccess::write_user_val(off_in_ptr, off as i64)?;
        }
        if let Some(off) = out_off {
            uaccess::write_user_val(off_out_ptr, off as i64)?;
        }
        Ok(total)
    }

    pub(super) fn read_kernel_at(
        &mut self,
        fd: i32,
        off: u64,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        self.mac_fd(fd, &["read"])?;
        let kind = match self.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::VfsFile { path, .. } => self
                .vfs
                .as_ref()
                .ok_or(Errno::ENOSYS)?
                .read(&path, off, out)
                .map_err(vfs_to_errno),
            FdKind::Memfd { id, .. } => crate::memfd::MEMFDS.lock().read(id, off as usize, out),
            FdKind::Ext4File { path, .. } => crate::ext4_file::RO_FS
                .lock()
                .as_mut()
                .ok_or(Errno::ENOENT)?
                .read_at(&path, off, out),
            FdKind::PipeRead { .. } | FdKind::PipeWrite { .. } | FdKind::UnixSock { .. } => {
                Err(Errno::ESPIPE)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    pub(super) fn read_kernel_seq(&mut self, fd: i32, out: &mut [u8]) -> Result<usize, Errno> {
        self.mac_fd(fd, &["read"])?;
        let kind = match self.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::PipeRead { id } => {
                let n = crate::pipe::pipe_read(id, out)?;
                if n > 0 {
                    wake_pipe_sched(self, id, true);
                }
                Ok(n)
            }
            FdKind::UnixSock { id } => crate::af_unix::UNIX_SOCKS.lock().recv(id, out),
            FdKind::VfsFile { path, offset } => {
                let n = self
                    .vfs
                    .as_ref()
                    .ok_or(Errno::ENOSYS)?
                    .read(&path, offset, out)
                    .map_err(vfs_to_errno)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::VfsFile { offset: o, .. },
                    ..
                })) = self.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n as u64);
                }
                Ok(n)
            }
            FdKind::Memfd { id, offset } => {
                let n = crate::memfd::MEMFDS.lock().read(id, offset, out)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::Memfd { offset: o, .. },
                    ..
                })) = self.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n);
                }
                Ok(n)
            }
            FdKind::Ext4File { path, offset } => {
                let n = crate::ext4_file::RO_FS
                    .lock()
                    .as_mut()
                    .ok_or(Errno::ENOENT)?
                    .read_at(&path, offset, out)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::Ext4File { offset: o, .. },
                    ..
                })) = self.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n as u64);
                }
                Ok(n)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    pub(super) fn write_kernel_at(
        &mut self,
        fd: i32,
        off: u64,
        data: &[u8],
    ) -> Result<usize, Errno> {
        self.mac_fd(fd, &["write"])?;
        let kind = match self.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::VfsFile { path, .. } => self
                .vfs
                .as_ref()
                .ok_or(Errno::ENOSYS)?
                .write(&path, off, data)
                .map_err(vfs_to_errno),
            FdKind::Memfd { id, .. } => crate::memfd::MEMFDS.lock().write(id, off as usize, data),
            FdKind::Ext4File { .. } => Err(Errno::EROFS),
            FdKind::PipeRead { .. } | FdKind::PipeWrite { .. } | FdKind::UnixSock { .. } => {
                Err(Errno::ESPIPE)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    pub(super) fn write_kernel_seq(&mut self, fd: i32, data: &[u8]) -> Result<usize, Errno> {
        self.mac_fd(fd, &["write"])?;
        let kind = match self.files.lock().fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::Stdout | FdKind::Stderr => {
                if let Ok(s) = core::str::from_utf8(data) {
                    console::write_str(s);
                } else {
                    for &b in data {
                        console::write_byte(b);
                    }
                }
                Ok(data.len())
            }
            FdKind::PipeWrite { id } => {
                let n = crate::pipe::pipe_write(id, data)?;
                if n > 0 {
                    wake_pipe_sched(self, id, false);
                }
                Ok(n)
            }
            FdKind::UnixSock { id } => crate::af_unix::UNIX_SOCKS.lock().send(id, data),
            FdKind::VfsFile { path, offset } => {
                let n = self
                    .vfs
                    .as_ref()
                    .ok_or(Errno::ENOSYS)?
                    .write(&path, offset, data)
                    .map_err(vfs_to_errno)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::VfsFile { offset: o, .. },
                    ..
                })) = self.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n as u64);
                }
                Ok(n)
            }
            FdKind::Memfd { id, offset } => {
                let n = crate::memfd::MEMFDS.lock().write(id, offset, data)?;
                if let Some(Some(FdEntry {
                    kind: FdKind::Memfd { offset: o, .. },
                    ..
                })) = self.files.lock().fds.get_mut(fd as usize)
                {
                    *o = o.saturating_add(n);
                }
                Ok(n)
            }
            FdKind::Ext4File { .. } => Err(Errno::EROFS),
            _ => Err(Errno::EINVAL),
        }
    }
}
