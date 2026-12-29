use super::*;

impl SyscallHandler for KernelSyscallRuntime {
    fn on_syscall_enter(&mut self, event: rusnux_linux_compat::dispatch::SyscallTraceEvent) {
        self.syscall_count = self.syscall_count.saturating_add(1);
        self.seccomp_blocked = None;
        if self.seccomp_mode != SECCOMP_MODE_DISABLED {
            let verdict = self.evaluate_seccomp(event.nr, event.args);
            match seccomp_ret_action(verdict) {
                SECCOMP_RET_ALLOW | SECCOMP_RET_LOG => {}
                SECCOMP_RET_ERRNO => {
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    let code = seccomp_ret_data(verdict) as i32;
                    self.seccomp_blocked = Some(Errno::from_code(code).unwrap_or(Errno::EPERM));
                }
                SECCOMP_RET_TRAP => {
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    self.seccomp_blocked = Some(Errno::EPERM);
                }
                SECCOMP_RET_TRACE | SECCOMP_RET_USER_NOTIF => {
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    self.seccomp_blocked = Some(Errno::ENOSYS);
                }
                _ => {
                    // Covers SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, and fail-closed errors.
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    self.exit_status = Some(128 + 31);
                    self.seccomp_blocked = Some(Errno::EPERM);
                    if self.unwind_on_exit && usermode::is_user_mode_active() {
                        // SAFETY: `is_user_mode_active()` is true, so an active
                        // `enter_user_mode` frame exists on this CPU to unwind.
                        unsafe { usermode::exit_user_mode(128 + 31) };
                    }
                }
            }
        }
    }

    fn on_syscall_exit(&mut self, _event: rusnux_linux_compat::dispatch::SyscallTraceEvent) {
        self.seccomp_blocked = None;
    }

    fn write_user_utsname(&mut self, user_ptr: usize, uts: &UtsName) -> Result<(), Errno> {
        uaccess::write_user_val(user_ptr, *uts)
    }

    fn sys_write(&mut self, fd: i32, buf: usize, count: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 && count > 0 {
            return Err(Errno::EFAULT);
        }
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let kind = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        if matches!(kind, FdKind::Ext4File { .. }) {
            return Err(Errno::EROFS);
        }
        if let FdKind::SelinuxNode { name, .. } = &kind {
            if count == 0 {
                return self.selinux.write_node(name, &[]).map_err(selinux_to_errno);
            }
            if name == "load" {
                // Only the binary `policydb` header is parsed, so avoid heap-allocating
                // large policy blobs on constrained early heaps.
                uaccess::validate_user_range(buf, count, false)?;
                let mut hdr = [0u8; POLICYDB_EXT_HEADER_LEN];
                let take = count.min(hdr.len());
                uaccess::copy_from_user(buf, &mut hdr[..take])?;
                self.selinux
                    .write_node(name, &hdr[..take])
                    .map_err(selinux_to_errno)?;
                return Ok(count);
            }
            if count > MAX_SELINUX_NODE_WRITE {
                return Err(Errno::EFBIG);
            }
            uaccess::validate_user_range(buf, count, false)?;
            let mut tmp = [0u8; MAX_SELINUX_NODE_WRITE];
            uaccess::copy_from_user(buf, &mut tmp[..count])?;
            return self
                .selinux
                .write_node(name, &tmp[..count])
                .map_err(selinux_to_errno);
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
                    let off = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
                        Some(FdEntry {
                            kind: FdKind::VfsFile { offset, .. },
                            ..
                        }) => *offset,
                        _ => return Err(Errno::EBADF),
                    };
                    let vfs = self.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                    let n = vfs.write(path, off, chunk).map_err(vfs_to_errno)?;
                    if let Some(Some(FdEntry {
                        kind: FdKind::VfsFile { offset: o, .. },
                        ..
                    })) = self.fds.get_mut(fd as usize)
                    {
                        *o = o.saturating_add(n as u64);
                    }
                    Ok(n)
                }
                FdKind::PipeWrite { id } => self.pipes.write(*id, chunk),
                FdKind::Memfd { id, .. } => {
                    let off = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
                        Some(FdEntry {
                            kind: FdKind::Memfd { offset, .. },
                            ..
                        }) => *offset,
                        _ => return Err(Errno::EBADF),
                    };
                    let n = self.memfds.write(*id, off, chunk)?;
                    if let Some(Some(FdEntry {
                        kind: FdKind::Memfd { offset: o, .. },
                        ..
                    })) = self.fds.get_mut(fd as usize)
                    {
                        *o = o.saturating_add(n);
                    }
                    Ok(n)
                }
                FdKind::Ashmem { id, .. } => {
                    let off = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
                        Some(FdEntry {
                            kind: FdKind::Ashmem { offset, .. },
                            ..
                        }) => *offset,
                        _ => return Err(Errno::EBADF),
                    };
                    let entry = self.ashmem.get_mut(*id).ok_or(Errno::EBADF)?;
                    let region_size = entry.region.size();
                    if region_size == 0 || off >= region_size {
                        return Err(Errno::EINVAL);
                    }
                    let cap = region_size.min(MAX_ASHMEM_BACKING_SIZE);
                    if off >= cap {
                        return Err(Errno::ENOSPC);
                    }
                    let n = chunk.len().min(cap - off);
                    let end = off + n;
                    if end > entry.backing.len() {
                        entry.backing.resize(end, 0);
                    }
                    entry.backing[off..end].copy_from_slice(&chunk[..n]);
                    if let Some(Some(FdEntry {
                        kind: FdKind::Ashmem { offset: o, .. },
                        ..
                    })) = self.fds.get_mut(fd as usize)
                    {
                        *o = o.saturating_add(n);
                    }
                    Ok(n)
                }
                FdKind::UnixSock { id } => self.unix_socks.send(*id, chunk),
                _ => Err(Errno::EINVAL),
            };
            match res {
                Ok(n) => {
                    total += n;
                    if n < chunk.len() || (self.serial_shell && matches!(kind, FdKind::Stdin)) {
                        break;
                    }
                }
                Err(e) => {
                    return if total > 0 { Ok(total) } else { Err(e) };
                }
            }
        }
        Ok(total)
    }

    fn sys_read(&mut self, fd: i32, buf: usize, count: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 && count > 0 {
            return Err(Errno::EFAULT);
        }
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let kind = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        if let FdKind::SelinuxNode { name, offset } = &kind {
            if count == 0 {
                return Ok(0);
            }
            uaccess::validate_user_range(buf, count, true)?;
            let mut tmp = [0u8; 128];
            let node_len = self.selinux.read_node(name, &mut tmp).map_err(selinux_to_errno)?;
            if *offset >= node_len {
                return Ok(0);
            }
            let n = count.min(node_len - *offset);
            uaccess::copy_to_user(buf, &tmp[*offset..*offset + n])?;
            if let Some(Some(FdEntry {
                kind: FdKind::SelinuxNode { offset: o, .. },
                ..
            })) = self.fds.get_mut(fd as usize)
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
                    let mut n = 0usize;
                    while n < chunk.len() {
                        if let Some(b) = console::read_byte() {
                            if self.serial_shell {
                                match b {
                                    4 => break,
                                    8 | 127 => {
                                        if n > 0 {
                                            n -= 1;
                                            console::write_str("\x08 \x08");
                                        }
                                        continue;
                                    }
                                    13 | 10 => console::write_str("\n"),
                                    32..=126 => {
                                        console::write_str(core::str::from_utf8(&[b]).unwrap_or(""))
                                    }
                                    _ => (),
                                }
                            }
                            chunk[n] = if self.serial_shell && b == 13 { 10 } else { b };
                            n += 1;
                            if self.serial_shell && (b == 10 || b == 13) {
                                break;
                            }
                        } else if usermode::is_user_mode_active() && self.serial_shell {
                            core::hint::spin_loop();
                        } else {
                            break;
                        }
                    }
                    Ok(n)
                }
                FdKind::VfsFile { path, .. } => {
                    let off = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
                        Some(FdEntry {
                            kind: FdKind::VfsFile { offset, .. },
                            ..
                        }) => *offset,
                        _ => return Err(Errno::EBADF),
                    };
                    let vfs = self.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                    let n = vfs.read(path, off, chunk).map_err(vfs_to_errno)?;
                    if let Some(Some(FdEntry {
                        kind: FdKind::VfsFile { offset: o, .. },
                        ..
                    })) = self.fds.get_mut(fd as usize)
                    {
                        *o = o.saturating_add(n as u64);
                    }
                    Ok(n)
                }
                FdKind::PipeRead { id } => self.pipes.read(*id, chunk),
                FdKind::Memfd { id, .. } => {
                    let off = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
                        Some(FdEntry {
                            kind: FdKind::Memfd { offset, .. },
                            ..
                        }) => *offset,
                        _ => return Err(Errno::EBADF),
                    };
                    let n = self.memfds.read(*id, off, chunk)?;
                    if let Some(Some(FdEntry {
                        kind: FdKind::Memfd { offset: o, .. },
                        ..
                    })) = self.fds.get_mut(fd as usize)
                    {
                        *o = o.saturating_add(n);
                    }
                    Ok(n)
                }
                FdKind::Ashmem { id, .. } => {
                    let off = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
                        Some(FdEntry {
                            kind: FdKind::Ashmem { offset, .. },
                            ..
                        }) => *offset,
                        _ => return Err(Errno::EBADF),
                    };
                    let entry = self.ashmem.get(*id).ok_or(Errno::EBADF)?;
                    let region_size = entry.region.size();
                    if off >= region_size {
                        return Ok(0);
                    }
                    let n = chunk.len().min(region_size - off);
                    let avail_backing = entry.backing.len().saturating_sub(off).min(n);
                    if avail_backing > 0 {
                        chunk[..avail_backing]
                            .copy_from_slice(&entry.backing[off..off + avail_backing]);
                    }
                    if avail_backing < n {
                        chunk[avail_backing..n].fill(0);
                    }
                    if let Some(Some(FdEntry {
                        kind: FdKind::Ashmem { offset: o, .. },
                        ..
                    })) = self.fds.get_mut(fd as usize)
                    {
                        *o = o.saturating_add(n);
                    }
                    Ok(n)
                }
                FdKind::Ext4File { path, .. } => {
                    let off = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
                        Some(FdEntry {
                            kind: FdKind::Ext4File { offset, .. },
                            ..
                        }) => *offset,
                        _ => return Err(Errno::EBADF),
                    };
                    let backend = self.ro_fs.as_mut().ok_or(Errno::ENOENT)?;
                    let n = backend.read_at(path, off, chunk)?;
                    if let Some(Some(FdEntry {
                        kind: FdKind::Ext4File { offset: o, .. },
                        ..
                    })) = self.fds.get_mut(fd as usize)
                    {
                        *o = o.saturating_add(n as u64);
                    }
                    Ok(n)
                }
                FdKind::UnixSock { id } => self.unix_socks.recv(*id, chunk),
                _ => Err(Errno::EINVAL),
            };
            match res {
                Ok(n) => {
                    if n > 0 {
                        uaccess::copy_to_user(buf + total, &chunk[..n])?;
                    }
                    total += n;
                    if n < chunk.len() || (self.serial_shell && matches!(kind, FdKind::Stdin)) {
                        break;
                    }
                }
                Err(e) => {
                    return if total > 0 { Ok(total) } else { Err(e) };
                }
            }
        }
        Ok(total)
    }

    fn sys_pipe2(&mut self, pipefd: usize, flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if pipefd == 0 {
            return Err(Errno::EFAULT);
        }
        if (flags & !(O_CLOEXEC | O_NONBLOCK)) != 0 {
            return Err(Errno::EINVAL);
        }
        uaccess::validate_user_range(pipefd, size_of::<[i32; 2]>(), true)?;
        let fd_flags = if (flags & O_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = flags & O_NONBLOCK;
        let pipe_id = self.pipes.create()?;
        let rfd = match self.alloc_fd_from(0, FdKind::PipeRead { id: pipe_id }, fd_flags, status_flags) {
            Ok(fd) => fd,
            Err(e) => {
                self.pipes.close_reader(pipe_id);
                self.pipes.close_writer(pipe_id);
                return Err(e);
            }
        };
        let wfd = match self.alloc_fd_from(0, FdKind::PipeWrite { id: pipe_id }, fd_flags, status_flags) {
            Ok(fd) => fd,
            Err(e) => {
                self.fds[rfd as usize] = None;
                self.pipes.close_reader(pipe_id);
                self.pipes.close_writer(pipe_id);
                return Err(e);
            }
        };
        uaccess::write_user_val(pipefd, [rfd, wfd])?;
        Ok(0)
    }

    fn sys_dup(&mut self, oldfd: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if oldfd < 0 {
            return Err(Errno::EBADF);
        }
        let Some(Some(old_entry)) = self.fds.get(oldfd as usize) else {
            return Err(Errno::EBADF);
        };
        let old_kind = old_entry.kind.clone();
        let status_flags = old_entry.status_flags;
        let new_kind = self.clone_fd_ref(&old_kind);
        match self.alloc_fd_from(0, new_kind.clone(), 0, status_flags) {
            Ok(fd) => Ok(fd as usize),
            Err(e) => {
                self.drop_fd_kind(new_kind);
                Err(e)
            }
        }
    }

    fn sys_dup3(&mut self, oldfd: i32, newfd: i32, flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if oldfd < 0 || newfd < 0 || (newfd as usize) >= self.fds.len() {
            return Err(Errno::EBADF);
        }
        if oldfd == newfd || (flags & !O_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }
        let Some(Some(old_entry)) = self.fds.get(oldfd as usize) else {
            return Err(Errno::EBADF);
        };
        let old_kind = old_entry.kind.clone();
        let status_flags = old_entry.status_flags;
        let fd_flags = if (flags & O_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let new_kind = self.clone_fd_ref(&old_kind);
        if let Some(prev) = self.fds[newfd as usize].take() {
            self.drop_fd_kind(prev.kind);
        }
        self.fds[newfd as usize] = Some(FdEntry::new(new_kind, fd_flags, status_flags));
        Ok(newfd as usize)
    }

    fn sys_fcntl(&mut self, fd: i32, cmd: i32, arg: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        match cmd {
            F_DUPFD | F_DUPFD_CLOEXEC => {
                let Some(Some(old_entry)) = self.fds.get(fd as usize) else {
                    return Err(Errno::EBADF);
                };
                let old_kind = old_entry.kind.clone();
                let status_flags = old_entry.status_flags;
                let fd_flags = if cmd == F_DUPFD_CLOEXEC { FD_CLOEXEC } else { 0 };
                let new_kind = self.clone_fd_ref(&old_kind);
                match self.alloc_fd_from(arg, new_kind.clone(), fd_flags, status_flags) {
                    Ok(newfd) => Ok(newfd as usize),
                    Err(e) => {
                        self.drop_fd_kind(new_kind);
                        Err(e)
                    }
                }
            }
            F_GETFD => {
                let Some(Some(entry)) = self.fds.get(fd as usize) else {
                    return Err(Errno::EBADF);
                };
                Ok(entry.fd_flags as usize)
            }
            F_SETFD => {
                let Some(Some(entry)) = self.fds.get_mut(fd as usize) else {
                    return Err(Errno::EBADF);
                };
                entry.fd_flags = (arg as i32) & FD_CLOEXEC;
                Ok(0)
            }
            F_GETFL => {
                let Some(Some(entry)) = self.fds.get(fd as usize) else {
                    return Err(Errno::EBADF);
                };
                Ok(entry.status_flags as usize)
            }
            F_SETFL => {
                let Some(Some(entry)) = self.fds.get_mut(fd as usize) else {
                    return Err(Errno::EBADF);
                };
                entry.status_flags = (arg as i32) & O_NONBLOCK;
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn sys_lseek(&mut self, fd: i32, offset: isize, whence: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let Some(Some(entry)) = self.fds.get(fd as usize) else {
            return Err(Errno::EBADF);
        };
        match &entry.kind {
            FdKind::Memfd { id, offset: cur } => {
                let size = self.memfds.size(*id)? as isize;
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
                })) = self.fds.get_mut(fd as usize)
                {
                    *o = next as usize;
                }
                Ok(next as usize)
            }
            FdKind::VfsFile { offset: cur, .. } => {
                let base = match whence {
                    SEEK_SET => 0isize,
                    SEEK_CUR => *cur as isize,
                    _ => return Err(Errno::EINVAL),
                };
                let next = base.checked_add(offset).ok_or(Errno::EINVAL)?;
                if next < 0 {
                    return Err(Errno::EINVAL);
                }
                if let Some(Some(FdEntry {
                    kind: FdKind::VfsFile { offset: o, .. },
                    ..
                })) = self.fds.get_mut(fd as usize)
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
                let size = self.ashmem.get(*id).ok_or(Errno::EBADF)?.region.size() as isize;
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
                })) = self.fds.get_mut(fd as usize)
                {
                    *o = next as usize;
                }
                Ok(next as usize)
            }
            FdKind::SelinuxNode { name, offset: cur } => {
                let size = self.selinux_node_size(name).ok_or(Errno::ENOENT)? as isize;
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
                })) = self.fds.get_mut(fd as usize)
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
                        let size = self
                            .ro_fs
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
                })) = self.fds.get_mut(fd as usize)
                {
                    *o = next as u64;
                }
                Ok(next as usize)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn sys_memfd_create(&mut self, name: usize, flags: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let _name = self.read_cstr(name, 249)?;
        let fd_flags = if (flags & 1) != 0 { FD_CLOEXEC } else { 0 };
        let id = self.memfds.create()?;
        match self.alloc_fd_from(0, FdKind::Memfd { id, offset: 0 }, fd_flags, 0) {
            Ok(fd) => Ok(fd as usize),
            Err(e) => {
                self.memfds.close(id);
                Err(e)
            }
        }
    }

    fn sys_socket(&mut self, domain: i32, ty: i32, _protocol: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if domain != AF_UNIX {
            return Err(Errno::EAFNOSUPPORT);
        }
        if (ty & SOCK_TYPE_MASK) != SOCK_STREAM {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let fd_flags = if (ty & SOCK_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = ty & SOCK_NONBLOCK;
        let id = self.unix_socks.create()?;
        match self.alloc_fd_from(0, FdKind::UnixSock { id }, fd_flags, status_flags) {
            Ok(fd) => Ok(fd as usize),
            Err(e) => {
                self.unix_socks.close(id);
                Err(e)
            }
        }
    }

    fn sys_socketpair(
        &mut self,
        domain: i32,
        ty: i32,
        _protocol: i32,
        sv: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if sv == 0 {
            return Err(Errno::EFAULT);
        }
        if domain != AF_UNIX {
            return Err(Errno::EAFNOSUPPORT);
        }
        if (ty & SOCK_TYPE_MASK) != SOCK_STREAM {
            return Err(Errno::EPROTONOSUPPORT);
        }
        uaccess::validate_user_range(sv, size_of::<[i32; 2]>(), true)?;
        let fd_flags = if (ty & SOCK_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = ty & SOCK_NONBLOCK;
        let (a, b) = self.unix_socks.create_pair()?;
        let fd0 = match self.alloc_fd_from(0, FdKind::UnixSock { id: a }, fd_flags, status_flags) {
            Ok(fd) => fd,
            Err(e) => {
                self.unix_socks.close(a);
                self.unix_socks.close(b);
                return Err(e);
            }
        };
        let fd1 = match self.alloc_fd_from(0, FdKind::UnixSock { id: b }, fd_flags, status_flags) {
            Ok(fd) => fd,
            Err(e) => {
                self.fds[fd0 as usize] = None;
                self.unix_socks.close(a);
                self.unix_socks.close(b);
                return Err(e);
            }
        };
        uaccess::write_user_val(sv, [fd0, fd1])?;
        Ok(0)
    }

    fn sys_bind(&mut self, sockfd: i32, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.read_sockaddr_un_path(addr, addrlen)?;
        let id = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(FdEntry {
                kind: FdKind::UnixSock { id },
                ..
            }) => *id,
            Some(_) => return Err(Errno::ENOTSOCK),
            None => return Err(Errno::EBADF),
        };
        self.unix_socks.bind(id, &path)?;
        Ok(0)
    }

    fn sys_listen(&mut self, sockfd: i32, backlog: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let id = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(FdEntry {
                kind: FdKind::UnixSock { id },
                ..
            }) => *id,
            Some(_) => return Err(Errno::ENOTSOCK),
            None => return Err(Errno::EBADF),
        };
        self.unix_socks.listen(id, backlog)?;
        Ok(0)
    }

    fn sys_connect(&mut self, sockfd: i32, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.read_sockaddr_un_path(addr, addrlen)?;
        let id = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(FdEntry {
                kind: FdKind::UnixSock { id },
                ..
            }) => *id,
            Some(_) => return Err(Errno::ENOTSOCK),
            None => return Err(Errno::EBADF),
        };
        self.unix_socks.connect(id, &path)?;
        Ok(0)
    }

    fn sys_accept4(
        &mut self,
        sockfd: i32,
        _addr: usize,
        _addrlen: usize,
        flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let id = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(FdEntry {
                kind: FdKind::UnixSock { id },
                ..
            }) => *id,
            Some(_) => return Err(Errno::ENOTSOCK),
            None => return Err(Errno::EBADF),
        };
        let fd_flags = if (flags & SOCK_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = flags & SOCK_NONBLOCK;
        let conn_id = self.unix_socks.accept(id)?;
        match self.alloc_fd_from(0, FdKind::UnixSock { id: conn_id }, fd_flags, status_flags) {
            Ok(fd) => Ok(fd as usize),
            Err(e) => {
                self.unix_socks.close(conn_id);
                Err(e)
            }
        }
    }

    fn sys_sendto(
        &mut self,
        sockfd: i32,
        buf: usize,
        len: usize,
        _flags: i32,
        _dest_addr: usize,
        _addrlen: u32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 && len > 0 {
            return Err(Errno::EFAULT);
        }
        let id = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(FdEntry {
                kind: FdKind::UnixSock { id },
                ..
            }) => *id,
            Some(_) => return Err(Errno::ENOTSOCK),
            None => return Err(Errno::EBADF),
        };
        if len == 0 {
            return self.unix_socks.send(id, &[]);
        }
        uaccess::validate_user_range(buf, len, false)?;
        let mut chunk = [0u8; 256];
        let mut total = 0usize;
        while total < len {
            let take = (len - total).min(chunk.len());
            uaccess::copy_from_user(buf + total, &mut chunk[..take])?;
            match self.unix_socks.send(id, &chunk[..take]) {
                Ok(n) => {
                    total += n;
                    if n < take {
                        break;
                    }
                }
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
            }
        }
        Ok(total)
    }

    fn sys_recvfrom(
        &mut self,
        sockfd: i32,
        buf: usize,
        len: usize,
        _flags: i32,
        _src_addr: usize,
        _addrlen: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 && len > 0 {
            return Err(Errno::EFAULT);
        }
        let id = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(FdEntry {
                kind: FdKind::UnixSock { id },
                ..
            }) => *id,
            Some(_) => return Err(Errno::ENOTSOCK),
            None => return Err(Errno::EBADF),
        };
        if len == 0 {
            return self.unix_socks.recv(id, &mut []);
        }
        uaccess::validate_user_range(buf, len, true)?;
        let mut chunk = [0u8; 256];
        let mut total = 0usize;
        while total < len {
            let take = (len - total).min(chunk.len());
            match self.unix_socks.recv(id, &mut chunk[..take]) {
                Ok(n) => {
                    if n > 0 {
                        uaccess::copy_to_user(buf + total, &chunk[..n])?;
                    }
                    total += n;
                    if n < take {
                        break;
                    }
                }
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
            }
        }
        Ok(total)
    }

    fn sys_getrandom(&mut self, buf: usize, buflen: usize, _flags: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 && buflen > 0 {
            return Err(Errno::EFAULT);
        }
        if buflen == 0 {
            return Ok(0);
        }
        uaccess::validate_user_range(buf, buflen, true)?;
        let mut chunk = [0u8; 256];
        let mut total = 0usize;
        while total < buflen {
            let take = (buflen - total).min(chunk.len());
            crate::rng::fill_random(&mut chunk[..take]);
            uaccess::copy_to_user(buf + total, &chunk[..take])?;
            total += take;
        }
        Ok(buflen)
    }

    fn sys_prctl(
        &mut self,
        option: i32,
        arg2: usize,
        arg3: usize,
        _arg4: usize,
        _arg5: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        match option {
            PR_SET_NAME => {
                let mut comm = [0u8; 16];
                uaccess::copy_cstr_bytes_from_user(arg2, &mut comm[..15])?;
                self.comm = comm;
                Ok(0)
            }
            PR_GET_NAME => {
                uaccess::copy_to_user(arg2, &self.comm)?;
                Ok(0)
            }
            PR_GET_SECCOMP => Ok(self.seccomp_mode as usize),
            PR_SET_SECCOMP => match arg2 as u32 {
                SECCOMP_MODE_STRICT => self.sys_seccomp(SECCOMP_SET_MODE_STRICT, 0, 0),
                SECCOMP_MODE_FILTER => self.install_seccomp_filter(0, arg3),
                _ => Err(Errno::EINVAL),
            },
            PR_GET_DUMPABLE => Ok(self.dumpable),
            PR_SET_DUMPABLE => {
                self.dumpable = if arg2 == 0 { 0 } else { 1 };
                Ok(0)
            }
            PR_SET_NO_NEW_PRIVS => {
                if arg2 != 1 {
                    return Err(Errno::EINVAL);
                }
                self.no_new_privs = true;
                Ok(0)
            }
            PR_GET_NO_NEW_PRIVS => Ok(usize::from(self.no_new_privs)),
            PR_SET_VMA => Ok(0),
            _ => Err(Errno::EINVAL),
        }
    }

    fn sys_seccomp(&mut self, op: u32, flags: u32, args: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        match op {
            SECCOMP_SET_MODE_STRICT => {
                if flags != 0 || args != 0 || self.seccomp_mode == SECCOMP_MODE_FILTER {
                    return Err(Errno::EINVAL);
                }
                self.seccomp_mode = SECCOMP_MODE_STRICT;
                Ok(0)
            }
            SECCOMP_SET_MODE_FILTER => self.install_seccomp_filter(flags, args),
            SECCOMP_GET_ACTION_AVAIL => {
                if flags != 0 {
                    return Err(Errno::EINVAL);
                }
                if args == 0 {
                    return Err(Errno::EFAULT);
                }
                let action: u32 = uaccess::read_user_val(args)?;
                match action {
                    SECCOMP_RET_KILL_PROCESS
                    | SECCOMP_RET_KILL_THREAD
                    | SECCOMP_RET_TRAP
                    | SECCOMP_RET_ERRNO
                    | SECCOMP_RET_USER_NOTIF
                    | SECCOMP_RET_TRACE
                    | SECCOMP_RET_LOG
                    | SECCOMP_RET_ALLOW => Ok(0),
                    _ => Err(Errno::EOPNOTSUPP),
                }
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn sys_unhandled(&mut self, nr: usize, args: [usize; 6]) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        match nr {
            SYS_FTRUNCATE_NR => self.ftruncate_fd(args[0] as i32, args[1]),
            SYS_UMASK => {
                let prev = self.umask;
                self.umask = (args[0] as u32) & 0o777;
                Ok(prev as usize)
            }
            SYS_PERSONALITY => {
                let prev = self.personality;
                if args[0] != u32::MAX as usize && args[0] != usize::MAX {
                    self.personality = args[0] as u32;
                }
                Ok(prev as usize)
            }
            _ => Err(Errno::ENOSYS),
        }
    }

    fn sys_getcwd(&mut self, buf: usize, size: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let n = self.cwd.len();
        if size <= n {
            return Err(Errno::ERANGE);
        }
        uaccess::copy_to_user(buf, self.cwd.as_bytes())?;
        uaccess::copy_to_user(buf + n, &[0])?;
        Ok(n + 1)
    }

    fn sys_chdir(&mut self, ptr: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.absolute(&self.read_cstr(ptr, 256)?);
        let st = self
            .vfs
            .as_ref()
            .ok_or(Errno::ENOENT)?
            .stat(&path)
            .map_err(vfs_to_errno)?;
        if st.kind != NodeKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        self.cwd = path;
        Ok(0)
    }

    fn sys_getdents64(&mut self, fd: i32, dirp: usize, count: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let entry = self
            .fds
            .get_mut(fd as usize)
            .and_then(Option::as_mut)
            .ok_or(Errno::EBADF)?;
        let FdKind::VfsFile { path, offset } = &mut entry.kind else {
            return Err(Errno::ENOTDIR);
        };
        let dir = self
            .vfs
            .as_ref()
            .ok_or(Errno::ENOENT)?
            .readdir(path)
            .map_err(vfs_to_errno)?;
        let mut total = 0;
        for (idx, e) in dir.iter().enumerate().skip(*offset as usize) {
            let size = (20 + e.name.len()).next_multiple_of(8);
            if size > count - total {
                if total == 0 {
                    return Err(Errno::EINVAL);
                }
                break;
            }
            let mut record = alloc::vec![0u8;size];
            record[..8].copy_from_slice(&e.ino.to_le_bytes());
            record[8..16].copy_from_slice(&((idx + 1) as u64).to_le_bytes());
            record[16..18].copy_from_slice(&(size as u16).to_le_bytes());
            record[18] = match e.kind {
                NodeKind::Directory => 4,
                NodeKind::Regular => 8,
                NodeKind::Symlink => 10,
                NodeKind::CharDevice => 2,
                NodeKind::BlockDevice => 6,
                NodeKind::Fifo => 1,
                NodeKind::Socket => 12,
            };
            record[19..19 + e.name.len()].copy_from_slice(e.name.as_bytes());
            uaccess::copy_to_user(dirp.checked_add(total).ok_or(Errno::EFAULT)?, &record)?;
            total += size;
            *offset = (idx + 1) as u64;
        }
        Ok(total)
    }

    fn sys_openat(
        &mut self,
        dirfd: i32,
        pathname: usize,
        flags: i32,
        _mode: u32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.resolve_at(dirfd, pathname)?;
        let fd_flags = if (flags & O_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = flags & O_NONBLOCK;

        if let Some(domain) = Self::parse_binder_domain(&path) {
            let pid = self.pid as i32;
            let euid = self.euid;
            let idx = Self::binder_index(domain);
            {
                let ctx = self.ensure_binder_ctx(domain);
                match ctx.register_process_with_euid(pid, euid) {
                    Ok(()) | Err(BinderError::ProcessAlreadyExists) => {}
                    Err(e) => return Err(binder_to_errno(e)),
                }
            }
            self.binders_open[idx] = self.binders_open[idx].saturating_add(1);
            match self.alloc_fd_from(0, FdKind::Binder { domain, offset: 0 }, fd_flags, status_flags) {
                Ok(fd) => return Ok(fd as usize),
                Err(e) => {
                    self.binders_open[idx] = self.binders_open[idx].saturating_sub(1);
                    if self.binders_open[idx] == 0 {
                        if let Some(ref mut ctx) = self.binders[idx] {
                            let _ = ctx.unregister_process(pid);
                        }
                    }
                    return Err(e);
                }
            }
        }

        if path == "/dev/ashmem" {
            let id = self.ashmem.create()?;
            match self.alloc_fd_from(0, FdKind::Ashmem { id, offset: 0 }, fd_flags, status_flags) {
                Ok(fd) => return Ok(fd as usize),
                Err(e) => {
                    self.ashmem.close(id);
                    return Err(e);
                }
            }
        }

        if let Some(node) = path.strip_prefix(SELINUX_FS_PREFIX) {
            if !is_known_selinux_node(node) {
                return Err(Errno::ENOENT);
            }
            let fd = self.alloc_fd_from(
                0,
                FdKind::SelinuxNode {
                    name: String::from(node),
                    offset: 0,
                },
                fd_flags,
                status_flags,
            )?;
            return Ok(fd as usize);
        }

        let vfs_err = if let Some(ref vfs) = self.vfs {
            match vfs.stat(&path) {
                Ok(_) => {
                    let fd = self.alloc_fd_from(
                        0,
                        FdKind::VfsFile { path, offset: 0 },
                        fd_flags,
                        status_flags,
                    )?;
                    return Ok(fd as usize);
                }
                Err(e) => Some(vfs_to_errno(e)),
            }
        } else {
            None
        };

        if let Some(ref mut backend) = self.ro_fs {
            let is_write = (flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC)) != 0;
            if let Some(_size) = backend.stat_size(&path) {
                if is_write {
                    return Err(Errno::EROFS);
                }
                let fd = self.alloc_fd_from(
                    0,
                    FdKind::Ext4File { path, offset: 0 },
                    fd_flags,
                    status_flags,
                )?;
                return Ok(fd as usize);
            }
            if (flags & O_CREAT) != 0 {
                return Err(Errno::EROFS);
            }
        }

        Err(vfs_err.unwrap_or(Errno::ENOENT))
    }

    fn sys_close(&mut self, fd: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 || (fd as usize) >= self.fds.len() {
            return Err(Errno::EBADF);
        }
        let Some(entry) = self.fds[fd as usize].take() else {
            return Err(Errno::EBADF);
        };
        self.drop_fd_kind(entry.kind);
        Ok(0)
    }

    fn sys_writev(&mut self, fd: i32, iov: usize, iovcnt: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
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
            let n = self.sys_write(fd, vec.iov_base, vec.iov_len)?;
            total = total.saturating_add(n);
            if n < vec.iov_len {
                break;
            }
        }
        Ok(total)
    }

    fn sys_pread64(
        &mut self,
        fd: i32,
        buf: usize,
        count: usize,
        offset: isize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if offset < 0 {
            return Err(Errno::EINVAL);
        }
        if buf == 0 && count > 0 {
            return Err(Errno::EFAULT);
        }
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let kind = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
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
                FdKind::Ext4File { path, .. } => {
                    let backend = self.ro_fs.as_mut().ok_or(Errno::ENOENT)?;
                    backend.read_at(path, cur_off, chunk)?
                }
                FdKind::Memfd { id, .. } => self.memfds.read(*id, cur_off as usize, chunk)?,
                FdKind::VfsFile { path, .. } => {
                    let vfs = self.vfs.as_ref().ok_or(Errno::ENOSYS)?;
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

    fn sys_faccessat(
        &mut self,
        dirfd: i32,
        pathname: usize,
        _mode: i32,
        _flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.resolve_at(dirfd, pathname)?;
        if Self::parse_binder_domain(&path).is_some() || path == "/dev/ashmem" {
            return Ok(0);
        }
        if let Some(node) = path.strip_prefix(SELINUX_FS_PREFIX) {
            return if is_known_selinux_node(node) {
                Ok(0)
            } else {
                Err(Errno::ENOENT)
            };
        }
        if let Some(ref vfs) = self.vfs {
            if vfs.stat(&path).is_ok() {
                return Ok(0);
            }
        }
        if let Some(ref mut backend) = self.ro_fs {
            if backend.stat_size(&path).is_some() {
                return Ok(0);
            }
        }
        Err(Errno::ENOENT)
    }

    fn sys_readlinkat(
        &mut self,
        dirfd: i32,
        pathname: usize,
        buf: usize,
        bufsiz: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.resolve_at(dirfd, pathname)?;
        if path == "/proc/self/exe" {
            let target = self.exec_path.as_bytes();
            let n = target.len().min(bufsiz);
            if n > 0 {
                if buf == 0 {
                    return Err(Errno::EFAULT);
                }
                uaccess::copy_to_user(buf, &target[..n])?;
            }
            return Ok(n);
        }
        if Self::parse_binder_domain(&path).is_some() || path == "/dev/ashmem" {
            return Err(Errno::EINVAL);
        }
        if let Some(node) = path.strip_prefix(SELINUX_FS_PREFIX) {
            return if is_known_selinux_node(node) {
                Err(Errno::EINVAL)
            } else {
                Err(Errno::ENOENT)
            };
        }
        if let Some(ref vfs) = self.vfs {
            if vfs.stat(&path).is_ok() {
                return Err(Errno::EINVAL);
            }
        }
        if let Some(ref mut backend) = self.ro_fs {
            if backend.stat_size(&path).is_some() {
                return Err(Errno::EINVAL);
            }
        }
        Err(Errno::ENOENT)
    }

    fn sys_newfstatat(
        &mut self,
        dirfd: i32,
        pathname: usize,
        statbuf: usize,
        flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if statbuf == 0 {
            return Err(Errno::EFAULT);
        }
        if (flags & AT_EMPTY_PATH) != 0 && pathname != 0 {
            let p = self.read_cstr(pathname, 256)?;
            if p.is_empty() {
                return self.sys_fstat(dirfd, statbuf);
            }
        }
        let path = self.resolve_at(dirfd, pathname)?;
        let mut st = AbiStat {
            st_nlink: 1,
            st_blksize: 4096,
            ..AbiStat::default()
        };
        if let Some(domain) = Self::parse_binder_domain(&path) {
            st.st_ino = 5000 + Self::binder_index(domain) as u64;
            st.st_mode = 0o020_666;
            uaccess::write_user_val(statbuf, st)?;
            return Ok(0);
        }
        if path == "/dev/ashmem" {
            st.st_ino = 6000;
            st.st_mode = 0o020_666;
            uaccess::write_user_val(statbuf, st)?;
            return Ok(0);
        }
        if let Some(node) = path.strip_prefix(SELINUX_FS_PREFIX) {
            let size = self.selinux_node_size(node).ok_or(Errno::ENOENT)?;
            st.st_ino = 7000;
            st.st_mode = 0o100_644;
            st.st_size = size as i64;
            uaccess::write_user_val(statbuf, st)?;
            return Ok(0);
        }
        if let Some(ref vfs) = self.vfs {
            if let Ok(vst) = vfs.stat(&path) {
                let ftype = match vst.kind {
                    NodeKind::Regular => 0o100_000,
                    NodeKind::Directory => 0o040_000,
                    NodeKind::CharDevice => 0o020_000,
                    NodeKind::BlockDevice => 0o060_000,
                    NodeKind::Symlink => 0o120_000,
                    NodeKind::Fifo => 0o010_000,
                    NodeKind::Socket => 0o140_000,
                };
                st.st_ino = vst.ino;
                st.st_mode = ftype | (vst.mode & 0o7777);
                st.st_uid = vst.uid;
                st.st_gid = vst.gid;
                st.st_rdev = vst.rdev;
                st.st_size = vst.size as i64;
                uaccess::write_user_val(statbuf, st)?;
                return Ok(0);
            }
        }
        if let Some(ref mut backend) = self.ro_fs {
            if let Some(size) = backend.stat_size(&path) {
                st.st_ino = 8000;
                st.st_mode = 0o100_644;
                st.st_size = size as i64;
                st.st_blocks = size.div_ceil(512) as i64;
                uaccess::write_user_val(statbuf, st)?;
                return Ok(0);
            }
        }
        Err(Errno::ENOENT)
    }

    fn sys_capget(&mut self, hdrp: usize, datap: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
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

    fn sys_getrlimit(&mut self, resource: u32, rlim: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if rlim == 0 {
            return Err(Errno::EFAULT);
        }
        let lim = match resource {
            RLIMIT_STACK => Rlimit {
                rlim_cur: DEFAULT_STACK_RLIMIT,
                rlim_max: RLIM_INFINITY,
            },
            RLIMIT_NOFILE => Rlimit {
                rlim_cur: DEFAULT_NOFILE_RLIMIT,
                rlim_max: DEFAULT_NOFILE_RLIMIT * 4,
            },
            RLIMIT_AS => Rlimit {
                rlim_cur: RLIM_INFINITY,
                rlim_max: RLIM_INFINITY,
            },
            _ => Rlimit {
                rlim_cur: RLIM_INFINITY,
                rlim_max: RLIM_INFINITY,
            },
        };
        uaccess::write_user_val(rlim, lim)?;
        Ok(0)
    }

    fn sys_prlimit64(
        &mut self,
        _pid: i32,
        resource: u32,
        _new_limit: usize,
        old_limit: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if old_limit != 0 {
            self.sys_getrlimit(resource, old_limit)?;
        }
        Ok(0)
    }

    fn sys_rt_sigaction(
        &mut self,
        _sig: i32,
        _act: usize,
        oldact: usize,
        _sigsetsize: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if oldact != 0 {
            uaccess::write_user_val(oldact, rusnux_linux_compat::types::KernelSigAction::default())?;
        }
        Ok(0)
    }

    fn sys_rt_sigprocmask(
        &mut self,
        _how: i32,
        _set: usize,
        oldset: usize,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if oldset != 0 && sigsetsize > 0 {
            let zeros = [0u8; 8];
            let n = sigsetsize.min(zeros.len());
            uaccess::copy_to_user(oldset, &zeros[..n])?;
        }
        Ok(0)
    }

    fn sys_sigaltstack(&mut self, _ss: usize, _old_ss: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_madvise(&mut self, _addr: usize, _len: usize, _advice: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_sched_yield(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_sched_setparam(&mut self, _pid: i32, _param: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_sched_setscheduler(
        &mut self,
        _pid: i32,
        policy: i32,
        _param: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if !(SCHED_NORMAL..=SCHED_MAX_POLICY).contains(&policy) {
            return Err(Errno::EINVAL);
        }
        Ok(0)
    }

    fn sys_sched_getscheduler(&mut self, _pid: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(SCHED_NORMAL as usize)
    }

    fn sys_sched_getparam(&mut self, _pid: i32, param: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if param == 0 {
            return Err(Errno::EINVAL);
        }
        uaccess::write_user_val(param, SchedParam { sched_priority: 0 })?;
        Ok(0)
    }

    fn sys_sched_get_priority_max(&mut self, policy: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        match policy {
            SCHED_FIFO | SCHED_RR => Ok(99),
            SCHED_NORMAL..=SCHED_MAX_POLICY => Ok(0),
            _ => Err(Errno::EINVAL),
        }
    }

    fn sys_sched_get_priority_min(&mut self, policy: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        match policy {
            SCHED_FIFO | SCHED_RR => Ok(1),
            SCHED_NORMAL..=SCHED_MAX_POLICY => Ok(0),
            _ => Err(Errno::EINVAL),
        }
    }

    fn sys_sched_rr_get_interval(&mut self, _pid: i32, interval: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if interval == 0 {
            return Err(Errno::EFAULT);
        }
        uaccess::write_user_val(
            interval,
            Timespec {
                tv_sec: 0,
                tv_nsec: 10_000_000,
            },
        )?;
        Ok(0)
    }

    fn sys_sched_getaffinity(
        &mut self,
        _pid: i32,
        len: usize,
        mask: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if len < size_of::<u64>() {
            return Err(Errno::EINVAL);
        }
        if mask == 0 {
            return Err(Errno::EFAULT);
        }
        let ncpus = self.cpu_count.clamp(1, 64);
        let cpu_mask: u64 = if ncpus >= 64 {
            u64::MAX
        } else {
            (1u64 << ncpus) - 1
        };
        let bytes = cpu_mask.to_le_bytes();
        let copy_len = len.min(128);
        uaccess::validate_user_range(mask, copy_len, true)?;
        uaccess::copy_to_user(mask, &bytes)?;
        if copy_len > bytes.len() {
            let zeros = [0u8; 32];
            let mut off = bytes.len();
            while off < copy_len {
                let take = (copy_len - off).min(zeros.len());
                uaccess::copy_to_user(mask + off, &zeros[..take])?;
                off += take;
            }
        }
        Ok(size_of::<u64>())
    }

    fn sys_sched_setaffinity(
        &mut self,
        _pid: i32,
        _len: usize,
        _mask: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_fstat(&mut self, fd: i32, statbuf: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if statbuf == 0 || fd < 0 {
            return Err(if fd < 0 { Errno::EBADF } else { Errno::EFAULT });
        }
        let slot = self.fds.get(fd as usize).and_then(|s| s.as_ref());
        let Some(entry) = slot else {
            return Err(Errno::EBADF);
        };
        let mut st = AbiStat {
            st_nlink: 1,
            st_blksize: 4096,
            ..AbiStat::default()
        };
        match &entry.kind {
            FdKind::Stdin | FdKind::Stdout | FdKind::Stderr => {
                st.st_ino = (fd + 1) as u64;
                st.st_mode = 0o020_666; // S_IFCHR | 0666
            }
            FdKind::Epoll { .. } => {
                st.st_ino = 1000 + fd as u64;
                st.st_mode = 0o010_600;
            }
            FdKind::PipeRead { id } | FdKind::PipeWrite { id } => {
                st.st_ino = 2000 + *id as u64;
                st.st_mode = 0o010_600; // S_IFIFO | 0600
            }
            FdKind::Memfd { id, .. } => {
                st.st_ino = 3000 + *id as u64;
                st.st_mode = 0o100_600; // S_IFREG | 0600
                st.st_size = self.memfds.size(*id)? as i64;
            }
            FdKind::UnixSock { id } => {
                st.st_ino = 4000 + *id as u64;
                st.st_mode = 0o140_777; // S_IFSOCK | 0777
            }
            FdKind::Binder { domain, .. } => {
                st.st_ino = 5000 + Self::binder_index(*domain) as u64;
                st.st_mode = 0o020_666; // S_IFCHR | 0666
            }
            FdKind::Ashmem { id, .. } => {
                st.st_ino = 6000 + *id as u64;
                st.st_mode = 0o020_666; // S_IFCHR | 0666
                st.st_size = self.ashmem.get(*id).ok_or(Errno::EBADF)?.region.size() as i64;
            }
            FdKind::SelinuxNode { name, .. } => {
                st.st_ino = 7000 + fd as u64;
                st.st_mode = 0o100_644; // S_IFREG | 0644
                st.st_size = self.selinux_node_size(name).ok_or(Errno::ENOENT)? as i64;
            }
            FdKind::Ext4File { path, .. } => {
                let file_path = path.clone();
                let size = self
                    .ro_fs
                    .as_mut()
                    .and_then(|fs| fs.stat_size(&file_path))
                    .ok_or(Errno::ENOENT)?;
                st.st_ino = 8000 + fd as u64;
                st.st_mode = 0o100_644; // S_IFREG | 0644
                st.st_size = size as i64;
            }
            FdKind::VfsFile { path, .. } => {
                let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
                let vst = vfs.stat(path).map_err(vfs_to_errno)?;
                let ftype = match vst.kind {
                    NodeKind::Regular => 0o100_000,
                    NodeKind::Directory => 0o040_000,
                    NodeKind::CharDevice => 0o020_000,
                    NodeKind::BlockDevice => 0o060_000,
                    NodeKind::Symlink => 0o120_000,
                    NodeKind::Fifo => 0o010_000,
                    NodeKind::Socket => 0o140_000,
                };
                st.st_ino = vst.ino;
                st.st_mode = ftype | (vst.mode & 0o7777);
                st.st_uid = vst.uid;
                st.st_gid = vst.gid;
                st.st_rdev = vst.rdev;
                st.st_size = vst.size as i64;
            }
        }
        uaccess::write_user_val(statbuf, st)?;
        Ok(0)
    }

    fn sys_uname(&mut self, buf: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let mut uts = UtsName::default();
        write_default_utsname(&mut uts);
        self.write_user_utsname(buf, &uts)?;
        Ok(0)
    }

    fn sys_getpid(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(self.pid as usize)
    }

    fn sys_getppid(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(self.ppid as usize)
    }

    fn sys_gettid(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(self.tid as usize)
    }

    fn sys_getuid(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(self.uid as usize)
    }

    fn sys_geteuid(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(self.euid as usize)
    }

    fn sys_getgid(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(self.gid as usize)
    }

    fn sys_getegid(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(self.egid as usize)
    }

    fn sys_set_tid_address(&mut self, tidptr: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        self.clear_child_tid = tidptr;
        Ok(self.tid as usize)
    }

    fn sys_set_robust_list(&mut self, head: usize, len: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if len != 24 {
            return Err(Errno::EINVAL);
        }
        self.robust_list_head = head;
        self.robust_list_len = len;
        Ok(0)
    }

    fn sys_brk(&mut self, brk: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let req = brk as u64;
        if req == 0 || req < self.brk_base {
            return Ok(self.brk_cur as usize);
        }
        let aligned_old = align_up_u64(self.brk_cur, PAGE_SIZE as u64);
        let aligned_new = align_up_u64(req, PAGE_SIZE as u64);
        if aligned_new > aligned_old {
            self.map_new_user_pages(aligned_old, aligned_new, PageFlags::user_rw())?;
            let _ = self.vmm.add_area(VmArea::new(
                aligned_old,
                aligned_new,
                VmProt::rw().union(VmProt::USER),
                VmKind::Heap,
                "[heap]",
            ));
        }
        self.brk_cur = req;
        Ok(self.brk_cur as usize)
    }

    fn sys_mmap(
        &mut self,
        addr: usize,
        len: usize,
        prot: u32,
        flags: u32,
        fd: i32,
        offset: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let aligned_len = align_up_u64(len as u64, PAGE_SIZE as u64);
        let mflags = MmapFlags(flags);
        let mprot = MmapProt(prot);

        let va = if addr != 0 && mflags.is_fixed() {
            if (addr & (PAGE_SIZE - 1)) != 0 {
                return Err(Errno::EINVAL);
            }
            addr as u64
        } else {
            let gap = self
                .vmm
                .find_free_gap(aligned_len, PAGE_SIZE as u64, self.mmap_cursor)
                .ok_or(Errno::ENOMEM)?;
            self.mmap_cursor = gap.saturating_add(aligned_len);
            gap
        };

        let is_file_backed = !mflags.is_anonymous() && fd >= 0;
        let map_flags = PageFlags {
            writable: mprot.contains(MmapProt::WRITE),
            executable: mprot.contains(MmapProt::EXEC),
            user: true,
            global: false,
            attr: rusnux_arch_aarch64::mmu::MemAttr::NormalWb,
        };
        if !is_file_backed {
            self.map_new_user_pages(va, va + aligned_len, map_flags)?;
        } else {
            let kind = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
                Some(entry) => entry.kind.clone(),
                None => return Err(Errno::EBADF),
            };
            if !matches!(
                kind,
                FdKind::Ext4File { .. } | FdKind::Memfd { .. } | FdKind::VfsFile { .. }
            ) {
                return Err(Errno::ENODEV);
            }
            if (offset & (PAGE_SIZE - 1)) != 0 {
                return Err(Errno::EINVAL);
            }
            let num_pages = (aligned_len as usize) / PAGE_SIZE;
            for p in 0..num_pages {
                let page_va = (va as usize) + p * PAGE_SIZE;
                let file_off = (offset as u64).checked_add((p * PAGE_SIZE) as u64).ok_or(Errno::EINVAL)?;
                let target_pa = if self.map_page_cb.is_some() {
                    self.alloc_backing_page().ok_or(Errno::ENOMEM)?
                } else {
                    uaccess::validate_user_range(page_va, PAGE_SIZE, true)?;
                    // SAFETY: `validate_user_range` verified writability of this page.
                    unsafe { core::ptr::write_bytes(page_va as *mut u8, 0, PAGE_SIZE) };
                    page_va
                };
                // SAFETY: `target_pa` is a freshly zeroed, unaliased 4 KiB page directly
                // addressable in kernel identity mapping (or validated writable in EL1 tests).
                let dst = unsafe { core::slice::from_raw_parts_mut(target_pa as *mut u8, PAGE_SIZE) };
                let copied = match &kind {
                    FdKind::Ext4File { path, .. } => {
                        let backend = self.ro_fs.as_mut().ok_or(Errno::ENOENT)?;
                        backend.read_at(path, file_off, dst)?
                    }
                    FdKind::Memfd { id, .. } => self.memfds.read(*id, file_off as usize, dst)?,
                    FdKind::VfsFile { path, .. } => {
                        let vfs = self.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                        vfs.read(path, file_off, dst).map_err(vfs_to_errno)?
                    }
                    _ => 0,
                };
                if copied < PAGE_SIZE {
                    dst[copied..].fill(0);
                }
                if let Some(cb) = self.map_page_cb {
                    rusnux_arch_aarch64::sysregs::clean_inv_dcache_range(target_pa, PAGE_SIZE);
                    cb(page_va, target_pa, map_flags).map_err(|()| Errno::ENOMEM)?;
                }
            }
            if self.map_page_cb.is_some() {
                if map_flags.executable {
                    rusnux_arch_aarch64::sysregs::icache_inv_all();
                }
                rusnux_arch_aarch64::sysregs::tlbi_vmalle1is();
            }
        }

        let mut vm_prot = VmProt::USER;
        if mprot.contains(MmapProt::READ) {
            vm_prot = vm_prot.union(VmProt::READ);
        }
        if mprot.contains(MmapProt::WRITE) {
            vm_prot = vm_prot.union(VmProt::WRITE);
        }
        if mprot.contains(MmapProt::EXEC) {
            vm_prot = vm_prot.union(VmProt::EXEC);
        }
        let _ = self.vmm.add_area(VmArea::new(
            va,
            va + aligned_len,
            vm_prot,
            VmKind::Anonymous,
            "[anon]",
        ));
        Ok(va as usize)
    }

    fn sys_munmap(&mut self, addr: usize, len: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if (addr & (PAGE_SIZE - 1)) != 0 || len == 0 {
            return Err(Errno::EINVAL);
        }
        let _ = self.vmm.remove_area(addr as u64);
        Ok(0)
    }

    fn sys_mprotect(&mut self, addr: usize, len: usize, prot: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if (addr & (PAGE_SIZE - 1)) != 0 || len == 0 {
            return Err(Errno::EINVAL);
        }
        let mprot = MmapProt(prot);
        let mut vm_prot = VmProt::USER;
        if mprot.contains(MmapProt::READ) {
            vm_prot = vm_prot.union(VmProt::READ);
        }
        if mprot.contains(MmapProt::WRITE) {
            vm_prot = vm_prot.union(VmProt::WRITE);
        }
        if mprot.contains(MmapProt::EXEC) {
            vm_prot = vm_prot.union(VmProt::EXEC);
        }
        let _ = self.vmm.protect(addr as u64, vm_prot);
        Ok(0)
    }

    fn sys_clock_gettime(&mut self, clockid: i32, tp: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if tp == 0 {
            return Err(Errno::EFAULT);
        }
        match clockid {
            CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_BOOTTIME => {
                let ns = timer::uptime_ns();
                let ts = Timespec {
                    tv_sec: (ns / 1_000_000_000) as i64,
                    tv_nsec: (ns % 1_000_000_000) as i64,
                };
                uaccess::write_user_val(tp, ts)?;
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn sys_clock_getres(&mut self, _clockid: i32, tp: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if tp == 0 {
            return Ok(0);
        }
        let freq = timer::frequency_hz();
        let res_ns = 1_000_000_000u64
            .checked_div(freq)
            .unwrap_or(1)
            .max(1) as i64;
        let ts = Timespec {
            tv_sec: 0,
            tv_nsec: res_ns,
        };
        uaccess::write_user_val(tp, ts)?;
        Ok(0)
    }

    fn sys_nanosleep(&mut self, req: usize, rem: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let ts: Timespec = uaccess::read_user_val(req)?;
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }
        let total_us = (ts.tv_sec as u64)
            .saturating_mul(1_000_000)
            .saturating_add((ts.tv_nsec as u64) / 1_000);
        timer::delay_us(total_us);
        if rem != 0 {
            uaccess::write_user_val(
                rem,
                Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
            )?;
        }
        Ok(0)
    }

    fn sys_epoll_create1(&mut self, _flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let fd = self.alloc_fd(FdKind::Epoll {
            entries: Vec::new(),
        })?;
        Ok(fd as usize)
    }

    fn sys_epoll_ctl(
        &mut self,
        epfd: i32,
        op: i32,
        fd: i32,
        event: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if epfd < 0 || (epfd as usize) >= self.fds.len() {
            return Err(Errno::EBADF);
        }
        let Some(FdEntry {
            kind: FdKind::Epoll { entries },
            ..
        }) = self.fds[epfd as usize].as_mut()
        else {
            return Err(Errno::EINVAL);
        };
        match op {
            EPOLL_CTL_ADD => {
                if event == 0 {
                    return Err(Errno::EFAULT);
                }
                if entries.iter().any(|e| e.fd == fd) {
                    return Err(Errno::EEXIST);
                }
                if entries.len() >= MAX_EPOLL_EVENTS {
                    return Err(Errno::ENOSPC);
                }
                let ev: EpollEvent = uaccess::read_user_val(event)?;
                entries.push(EpollEntry {
                    fd,
                    events: ev.events,
                    data: ev.data,
                });
                Ok(0)
            }
            EPOLL_CTL_MOD => {
                let ev: EpollEvent = uaccess::read_user_val(event)?;
                let entry = entries.iter_mut().find(|e| e.fd == fd).ok_or(Errno::ENOENT)?;
                entry.events = ev.events;
                entry.data = ev.data;
                Ok(0)
            }
            EPOLL_CTL_DEL => {
                let pos = entries
                    .iter()
                    .position(|e| e.fd == fd)
                    .ok_or(Errno::ENOENT)?;
                entries.remove(pos);
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn sys_epoll_pwait(
        &mut self,
        epfd: i32,
        events: usize,
        maxevents: i32,
        timeout: i32,
        _sigmask: usize,
        _sigsetsize: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if events == 0 || maxevents <= 0 {
            return Err(Errno::EINVAL);
        }
        let snapshot: Vec<EpollEntry> = match self.fds.get(epfd as usize).and_then(|s| s.as_ref()) {
            Some(FdEntry {
                kind: FdKind::Epoll { entries },
                ..
            }) => entries.clone(),
            _ => return Err(Errno::EBADF),
        };
        let mut ready = 0usize;
        for entry in snapshot {
            if ready >= maxevents as usize {
                break;
            }
            let mask = entry.events & (EPOLLIN | EPOLLOUT);
            if mask != 0 {
                let out_ev = EpollEvent {
                    events: mask,
                    _pad: 0,
                    data: entry.data,
                };
                let offset = ready
                    .checked_mul(size_of::<EpollEvent>())
                    .ok_or(Errno::EFAULT)?;
                let dst = events.checked_add(offset).ok_or(Errno::EFAULT)?;
                uaccess::write_user_val(dst, out_ev)?;
                ready += 1;
            }
        }
        if ready == 0 && timeout > 0 {
            timer::delay_us((timeout as u64).min(10) * 1_000);
        }
        Ok(ready)
    }

    fn sys_futex(
        &mut self,
        uaddr: usize,
        op: u32,
        val: u32,
        _timeout: usize,
        _uaddr2: usize,
        _val3: u32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if uaddr == 0 || (uaddr & 3) != 0 {
            return Err(Errno::EINVAL);
        }
        let cmd = FutexOp::new(op).cmd();
        match cmd {
            FutexOp::WAIT | FutexOp::WAIT_BITSET => {
                let cur = uaccess::read_user_u32_volatile(uaddr)?;
                if cur != val {
                    return Err(Errno::EAGAIN);
                }
                // Record waiter slot (single-threaded EL0 smoke returns ETIMEDOUT/0
                // rather than deadlocking the CPU when no peer thread exists).
                for slot in self.futex_waiters.iter_mut() {
                    if !slot.active {
                        *slot = FutexWaiter {
                            uaddr,
                            tid: self.tid,
                            active: true,
                        };
                        break;
                    }
                }
                Ok(0)
            }
            FutexOp::WAKE | FutexOp::WAKE_BITSET => {
                let mut woken = 0usize;
                for slot in self.futex_waiters.iter_mut() {
                    if woken >= val as usize {
                        break;
                    }
                    if slot.active && slot.uaddr == uaddr {
                        slot.active = false;
                        let _ = self.scheduler.wake(slot.tid);
                        woken += 1;
                    }
                }
                Ok(woken)
            }
            _ => Err(Errno::ENOSYS),
        }
    }

    fn sys_clone(
        &mut self,
        _flags: usize,
        stack: usize,
        ptid: usize,
        _tls: usize,
        ctid: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let child_pid = self.next_child_pid;
        self.next_child_pid += 1;
        let _ = self.scheduler.spawn("clone-child", 0, stack);
        if ptid != 0 {
            uaccess::write_user_val(ptid, child_pid as u32)?;
        }
        if ctid != 0 {
            uaccess::write_user_val(ctid, child_pid as u32)?;
        }
        Ok(child_pid as usize)
    }

    fn sys_execve(
        &mut self,
        filename: usize,
        _argv: usize,
        _envp: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.read_cstr(filename, 256)?;
        if let Some(hook) = self.execve_hook {
            let code = hook(&path)?;
            return Ok(code as usize);
        }
        Err(Errno::ENOENT)
    }

    fn sys_wait4(
        &mut self,
        pid: i32,
        wstatus: usize,
        _options: i32,
        _rusage: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let i = self
            .zombies
            .iter()
            .position(|(p, _)| pid == -1 || pid == 0 || *p == pid as u64)
            .ok_or(Errno::ECHILD)?;
        let (child, status) = self.zombies[i];
        if wstatus != 0 {
            uaccess::write_user_val(wstatus, status)?;
        }
        self.zombies.remove(i);
        Ok(child as usize)
    }

    fn sys_ioctl(&mut self, fd: i32, cmd: u32, arg: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let kind = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::Binder { domain, .. } => {
                let pid = self.pid as i32;
                match cmd {
                    BINDER_VERSION => {
                        if arg == 0 {
                            return Err(Errno::EFAULT);
                        }
                        let ver: BinderVersion = self.ensure_binder_ctx(domain).protocol_version();
                        uaccess::write_user_val(arg, ver)?;
                        Ok(0)
                    }
                    BINDER_SET_MAX_THREADS => {
                        if arg == 0 {
                            return Err(Errno::EFAULT);
                        }
                        let max: u32 = uaccess::read_user_val(arg)?;
                        self.ensure_binder_ctx(domain)
                            .set_max_threads(max)
                            .map_err(binder_to_errno)?;
                        Ok(0)
                    }
                    BINDER_SET_CONTEXT_MGR => {
                        // Android passes literal integer 0 (not a pointer) for BINDER_SET_CONTEXT_MGR.
                        self.ensure_binder_ctx(domain)
                            .set_context_mgr(pid, 0)
                            .map_err(binder_to_errno)?;
                        Ok(0)
                    }
                    BINDER_SET_CONTEXT_MGR_EXT => {
                        if arg == 0 {
                            return Err(Errno::EFAULT);
                        }
                        let fbo: FlatBinderObject = uaccess::read_user_val(arg)?;
                        self.ensure_binder_ctx(domain)
                            .set_context_mgr(pid, fbo.flags)
                            .map_err(binder_to_errno)?;
                        Ok(0)
                    }
                    BINDER_THREAD_EXIT => Ok(0),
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
                        let (wconsumed, rconsumed) = self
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
                ASHMEM_PURGE_ALL_CACHES => Ok(self.ashmem.purge_all()),
                ASHMEM_SET_NAME => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let mut buf = [0u8; ASHMEM_NAME_LEN];
                    let len = uaccess::copy_cstr_bytes_from_user(arg, &mut buf)?;
                    let entry = self.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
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
                    let entry = self.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                    let ret = entry
                        .region
                        .ioctl(cmd, &mut AshmemIoctlArg::NameOut(&mut buf))
                        .map_err(ashmem_to_errno)?;
                    uaccess::copy_to_user(arg, &buf)?;
                    Ok(ret as usize)
                }
                ASHMEM_SET_SIZE => {
                    // Android passes size by value in `arg`, not as a pointer.
                    let entry = self.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                    entry
                        .region
                        .ioctl(cmd, &mut AshmemIoctlArg::Size(arg))
                        .map(|v| v as usize)
                        .map_err(ashmem_to_errno)
                }
                ASHMEM_GET_SIZE => {
                    let entry = self.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                    entry
                        .region
                        .ioctl(cmd, &mut AshmemIoctlArg::None)
                        .map(|v| v as usize)
                        .map_err(ashmem_to_errno)
                }
                ASHMEM_SET_PROT_MASK => {
                    // Android passes protection mask by value in `arg`, not as a pointer.
                    let entry = self.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                    entry
                        .region
                        .ioctl(cmd, &mut AshmemIoctlArg::ProtMask(arg))
                        .map(|v| v as usize)
                        .map_err(ashmem_to_errno)
                }
                ASHMEM_GET_PROT_MASK => {
                    let entry = self.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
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
                    let entry = self.ashmem.get_mut(id).ok_or(Errno::EBADF)?;
                    entry
                        .region
                        .ioctl(cmd, &mut AshmemIoctlArg::Pin(pin))
                        .map(|v| v as usize)
                        .map_err(ashmem_to_errno)
                }
                _ => Err(Errno::ENOTTY),
            },
            FdKind::VfsFile { path, .. } => {
                let vfs = self.vfs.as_ref().ok_or(Errno::ENOTTY)?;
                vfs.ioctl(&path, cmd, arg)
                    .map(|v| v as usize)
                    .map_err(vfs_to_errno)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn sys_exit(&mut self, status: i32) -> Result<usize, Errno> {
        self.exit_status = Some(status);
        if self.unwind_on_exit && usermode::is_user_mode_active() {
            // SAFETY: `is_user_mode_active()` is true, indicating an active
            // `enter_user_mode` frame on this CPU to unwind back into EL1.
            unsafe { usermode::exit_user_mode(status) };
        }
        Ok(0)
    }

    fn sys_exit_group(&mut self, status: i32) -> Result<usize, Errno> {
        self.exit_status = Some(status);
        if self.unwind_on_exit && usermode::is_user_mode_active() {
            // SAFETY: `is_user_mode_active()` is true, indicating an active
            // `enter_user_mode` frame on this CPU to unwind back into EL1.
            unsafe { usermode::exit_user_mode(status) };
        }
        Ok(0)
    }
}
