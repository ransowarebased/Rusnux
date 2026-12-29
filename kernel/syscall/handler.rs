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
        if let FdKind::EventFd { id } = &kind {
            if count < size_of::<u64>() {
                return Err(Errno::EINVAL);
            }
            let val: u64 = uaccess::read_user_val(buf)?;
            if val == u64::MAX {
                return Err(Errno::EINVAL);
            }
            let slot = self.posix.eventfds.get_mut(*id).and_then(Option::as_mut).ok_or(Errno::EBADF)?;
            slot.counter = slot.counter.checked_add(val).ok_or(Errno::EAGAIN)?;
            return Ok(size_of::<u64>());
        }
        if matches!(kind, FdKind::NetlinkSock { .. } | FdKind::InetSock { .. }) {
            return self.sys_sendto(fd, buf, count, 0, 0, 0);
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
                    let (mut off, status_flags) = match self.fds.get(fd as usize).and_then(|s| s.as_ref()) {
                        Some(FdEntry {
                            kind: FdKind::VfsFile { offset, .. },
                            status_flags,
                            ..
                        }) => (*offset, *status_flags),
                        _ => return Err(Errno::EBADF),
                    };
                    let vfs = self.vfs.as_ref().ok_or(Errno::ENOSYS)?;
                    if (status_flags & O_APPEND) != 0 {
                        if let Ok(st) = vfs.stat(path) {
                            off = st.size;
                        }
                    }
                    let n = vfs.write(path, off, chunk).map_err(vfs_to_errno)?;
                    if let Some(Some(FdEntry {
                        kind: FdKind::VfsFile { offset: o, .. },
                        ..
                    })) = self.fds.get_mut(fd as usize)
                    {
                        *o = off.saturating_add(n as u64);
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
        if let FdKind::EventFd { id } = &kind {
            if count < size_of::<u64>() {
                return Err(Errno::EINVAL);
            }
            let slot = self.posix.eventfds.get_mut(*id).and_then(Option::as_mut).ok_or(Errno::EBADF)?;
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
            uaccess::write_user_val(buf, out)?;
            return Ok(size_of::<u64>());
        }
        if matches!(kind, FdKind::NetlinkSock { .. } | FdKind::InetSock { .. }) {
            return self.sys_recvfrom(fd, buf, count, 0, 0, 0);
        }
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
                    let icanon = (self.posix.termios.c_lflag & ICANON) != 0;
                    let echo = (self.posix.termios.c_lflag & ECHO) != 0;
                    let icrnl = (self.posix.termios.c_iflag & ICRNL) != 0;
                    let mut n = 0usize;
                    while n < chunk.len() {
                        if let Some(b) = self.stdin_next_byte() {
                            if self.serial_shell {
                                if !icanon {
                                    let out = if icrnl && b == 13 { 10 } else { b };
                                    if echo {
                                        console::write_byte(out);
                                    }
                                    chunk[n] = out;
                                    n += 1;
                                    // Return immediately in raw/non-canonical mode once >=1 byte is read
                                    // unless more bytes are already queued in UART FIFO.
                                    if self.posix.stdin_peek.is_none() {
                                        if let Some(next) = console::read_byte() {
                                            self.posix.stdin_peek = Some(next);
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
                            chunk[n] = if self.serial_shell && icrnl && b == 13 { 10 } else { b };
                            n += 1;
                            if self.serial_shell && (b == 10 || b == 13) {
                                break;
                            }
                        } else if usermode::is_user_mode_active() && self.serial_shell {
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
                entry.status_flags = (arg as i32) & (O_NONBLOCK | O_APPEND);
                Ok(0)
            }
            F_GETLK | F_OFD_GETLK => {
                if self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
                    return Err(Errno::EBADF);
                }
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut fl: Flock = uaccess::read_user_val(arg)?;
                fl.l_type = F_UNLCK;
                uaccess::write_user_val(arg, fl)?;
                Ok(0)
            }
            F_SETLK | F_SETLKW | F_OFD_SETLK | F_OFD_SETLKW => {
                if self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
                    return Err(Errno::EBADF);
                }
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let _fl: Flock = uaccess::read_user_val(arg)?;
                Ok(0)
            }
            F_GETOWN => {
                if self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
                    return Err(Errno::EBADF);
                }
                Ok(self.pid as usize)
            }
            F_SETOWN => {
                if self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
                    return Err(Errno::EBADF);
                }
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
            FdKind::VfsFile { path, offset: cur } => {
                let base = match whence {
                    SEEK_SET => 0isize,
                    SEEK_CUR => *cur as isize,
                    SEEK_END => {
                        let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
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

    fn sys_socket(&mut self, domain: i32, ty: i32, protocol: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let sock_type = ty & SOCK_TYPE_MASK;
        let fd_flags = if (ty & SOCK_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = ty & SOCK_NONBLOCK;
        let nonblock = status_flags != 0;
        match domain {
            AF_UNIX => {
                let id = self.unix_socks.create_with_type(sock_type)?;
                if nonblock {
                    let _ = self.unix_socks.set_nonblock(id, true);
                }
                match self.alloc_fd_from(0, FdKind::UnixSock { id }, fd_flags, status_flags) {
                    Ok(fd) => Ok(fd as usize),
                    Err(e) => {
                        self.unix_socks.close(id);
                        Err(e)
                    }
                }
            }
            AF_NETLINK => {
                let id = self
                    .netlink_socks
                    .create(sock_type, protocol as u32)
                    .map_err(net_to_errno)?;
                if nonblock {
                    let _ = self.netlink_socks.set_nonblock(id, true);
                }
                match self.alloc_fd_from(0, FdKind::NetlinkSock { id }, fd_flags, status_flags) {
                    Ok(fd) => Ok(fd as usize),
                    Err(e) => {
                        self.netlink_socks.close(id);
                        Err(e)
                    }
                }
            }
            AF_INET | AF_INET6 => {
                let id = self
                    .inet_socks
                    .create(domain as u16, sock_type, protocol)
                    .map_err(net_to_errno)?;
                if nonblock {
                    let _ = self.inet_socks.set_nonblock(id, true);
                }
                match self.alloc_fd_from(0, FdKind::InetSock { id }, fd_flags, status_flags) {
                    Ok(fd) => Ok(fd as usize),
                    Err(e) => {
                        self.inet_socks.close(id);
                        Err(e)
                    }
                }
            }
            _ => Err(Errno::EAFNOSUPPORT),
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
        let sock_type = ty & SOCK_TYPE_MASK;
        uaccess::validate_user_range(sv, size_of::<[i32; 2]>(), true)?;
        let fd_flags = if (ty & SOCK_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = ty & SOCK_NONBLOCK;
        let nonblock = status_flags != 0;
        let (a, b) = self.unix_socks.create_pair_with_type(sock_type)?;
        if nonblock {
            let _ = self.unix_socks.set_nonblock(a, true);
            let _ = self.unix_socks.set_nonblock(b, true);
        }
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
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::UnixSock { id } => {
                let path = self.read_sockaddr_un_path(addr, addrlen)?;
                self.unix_socks.bind(id, &path)?;
                Ok(0)
            }
            FdKind::NetlinkSock { id } => {
                if addr == 0 || addrlen < 12 {
                    return Err(Errno::EINVAL);
                }
                let mut raw = [0u8; 12];
                uaccess::copy_from_user(addr, &mut raw)?;
                let family = u16::from_ne_bytes([raw[0], raw[1]]);
                if i32::from(family) != AF_NETLINK {
                    return Err(Errno::EAFNOSUPPORT);
                }
                let pid = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
                let groups = u32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
                let effective_pid = if pid == 0 { self.pid as u32 } else { pid };
                self.netlink_socks
                    .bind(id, effective_pid, groups)
                    .map_err(net_to_errno)?;
                Ok(0)
            }
            FdKind::InetSock { id } => {
                let sa_len = (addrlen as usize).min(28);
                let mut raw = [0u8; 28];
                uaccess::copy_from_user(addr, &mut raw[..sa_len])?;
                let ia = InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?;
                self.inet_socks.bind(id, ia).map_err(net_to_errno)?;
                Ok(0)
            }
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_listen(&mut self, sockfd: i32, backlog: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::UnixSock { id } => {
                self.unix_socks.listen(id, backlog)?;
                Ok(0)
            }
            FdKind::InetSock { id } => {
                self.inet_socks.listen(id, backlog).map_err(net_to_errno)?;
                Ok(0)
            }
            FdKind::NetlinkSock { .. } => Err(Errno::EOPNOTSUPP),
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_connect(&mut self, sockfd: i32, addr: usize, addrlen: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::UnixSock { id } => {
                let path = self.read_sockaddr_un_path(addr, addrlen)?;
                self.unix_socks.connect(id, &path)?;
                Ok(0)
            }
            FdKind::NetlinkSock { .. } => Ok(0),
            FdKind::InetSock { id } => {
                let sa_len = (addrlen as usize).min(28);
                let mut raw = [0u8; 28];
                uaccess::copy_from_user(addr, &mut raw[..sa_len])?;
                let ia = InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?;
                self.inet_socks.connect(id, ia).map_err(net_to_errno)?;
                Ok(0)
            }
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_accept4(
        &mut self,
        sockfd: i32,
        addr: usize,
        addrlen: usize,
        flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        let fd_flags = if (flags & SOCK_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = flags & SOCK_NONBLOCK;
        match kind {
            FdKind::UnixSock { id } => {
                let (conn_id, peer) = self.unix_socks.accept_with_peer(id)?;
                if status_flags != 0 {
                    let _ = self.unix_socks.set_nonblock(conn_id, true);
                }
                if addr != 0 && addrlen != 0 {
                    let _ = self.write_sockaddr_un(addr, addrlen, peer.as_deref());
                }
                match self.alloc_fd_from(0, FdKind::UnixSock { id: conn_id }, fd_flags, status_flags) {
                    Ok(fd) => Ok(fd as usize),
                    Err(e) => {
                        self.unix_socks.close(conn_id);
                        Err(e)
                    }
                }
            }
            FdKind::InetSock { id } => {
                let (conn_id, peer) = self.inet_socks.accept_with_peer(id).map_err(net_to_errno)?;
                if status_flags != 0 {
                    let _ = self.inet_socks.set_nonblock(conn_id, true);
                }
                if addr != 0 && addrlen != 0 {
                    if let Some(ia) = peer {
                        let _ = self.write_sockaddr_inet(addr, addrlen, ia);
                    }
                }
                match self.alloc_fd_from(0, FdKind::InetSock { id: conn_id }, fd_flags, status_flags) {
                    Ok(fd) => Ok(fd as usize),
                    Err(e) => {
                        self.inet_socks.close(conn_id);
                        Err(e)
                    }
                }
            }
            FdKind::NetlinkSock { .. } => Err(Errno::EOPNOTSUPP),
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_sendto(
        &mut self,
        sockfd: i32,
        buf: usize,
        len: usize,
        flags: i32,
        dest_addr: usize,
        addrlen: u32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 && len > 0 {
            return Err(Errno::EFAULT);
        }
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::UnixSock { id } => {
                let dest = if dest_addr != 0 && addrlen >= 3 {
                    Some(self.read_sockaddr_un_path(dest_addr, addrlen)?)
                } else {
                    None
                };
                if len == 0 {
                    return self.unix_socks.sendto(id, &[], dest.as_deref(), flags);
                }
                uaccess::validate_user_range(buf, len, false)?;
                let mut data = alloc::vec![0u8; len.min(4096)];
                if len <= 4096 {
                    uaccess::copy_from_user(buf, &mut data)?;
                    return self.unix_socks.sendto(id, &data, dest.as_deref(), flags);
                }
                let mut total = 0usize;
                while total < len {
                    let take = (len - total).min(data.len());
                    uaccess::copy_from_user(buf + total, &mut data[..take])?;
                    match self.unix_socks.sendto(id, &data[..take], dest.as_deref(), flags) {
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
            FdKind::NetlinkSock { id } => {
                let mut data = alloc::vec![0u8; len.min(4096)];
                uaccess::copy_from_user(buf, &mut data)?;
                self.netlink_socks.send(id, &data).map_err(net_to_errno)
            }
            FdKind::InetSock { id } => {
                let dest = if dest_addr != 0 && addrlen > 0 {
                    let sa_len = (addrlen as usize).min(28);
                    let mut raw = [0u8; 28];
                    uaccess::copy_from_user(dest_addr, &mut raw[..sa_len])?;
                    Some(InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?)
                } else {
                    None
                };
                let mut data = alloc::vec![0u8; len.min(4096)];
                uaccess::copy_from_user(buf, &mut data)?;
                self.inet_socks.sendto(id, &data, dest, flags).map_err(net_to_errno)
            }
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_recvfrom(
        &mut self,
        sockfd: i32,
        buf: usize,
        len: usize,
        flags: i32,
        src_addr: usize,
        addrlen: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 && len > 0 {
            return Err(Errno::EFAULT);
        }
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::UnixSock { id } => {
                if len == 0 {
                    let (n, peer) = self.unix_socks.recvfrom(id, &mut [], flags)?;
                    if src_addr != 0 && addrlen != 0 {
                        let _ = self.write_sockaddr_un(src_addr, addrlen, peer.as_deref());
                    }
                    return Ok(n);
                }
                uaccess::validate_user_range(buf, len, true)?;
                let mut tmp = alloc::vec![0u8; len.min(4096)];
                let (n, peer) = self.unix_socks.recvfrom(id, &mut tmp, flags)?;
                if n > 0 {
                    uaccess::copy_to_user(buf, &tmp[..n.min(len)])?;
                }
                if src_addr != 0 && addrlen != 0 {
                    let _ = self.write_sockaddr_un(src_addr, addrlen, peer.as_deref());
                }
                Ok(n)
            }
            FdKind::NetlinkSock { id } => {
                uaccess::validate_user_range(buf, len, true)?;
                let mut tmp = alloc::vec![0u8; len.min(8192)];
                let (n, pid, groups) = self.netlink_socks.recv(id, &mut tmp, flags).map_err(net_to_errno)?;
                let copy_n = n.min(tmp.len());
                if copy_n > 0 {
                    uaccess::copy_to_user(buf, &tmp[..copy_n])?;
                }
                if src_addr != 0 && addrlen != 0 {
                    let mut raw = [0u8; 12];
                    raw[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
                    raw[4..8].copy_from_slice(&pid.to_ne_bytes());
                    raw[8..12].copy_from_slice(&groups.to_ne_bytes());
                    let cur_len: u32 = uaccess::read_user_val(addrlen)?;
                    let w = (cur_len as usize).min(raw.len());
                    uaccess::copy_to_user(src_addr, &raw[..w])?;
                    uaccess::write_user_val(addrlen, raw.len() as u32)?;
                }
                Ok(n)
            }
            FdKind::InetSock { id } => {
                uaccess::validate_user_range(buf, len, true)?;
                let mut tmp = alloc::vec![0u8; len.min(4096)];
                let (n, peer) = self.inet_socks.recvfrom(id, &mut tmp, flags).map_err(net_to_errno)?;
                let copy_n = n.min(tmp.len());
                if copy_n > 0 {
                    uaccess::copy_to_user(buf, &tmp[..copy_n])?;
                }
                if src_addr != 0 && addrlen != 0 {
                    if let Some(ia) = peer {
                        let _ = self.write_sockaddr_inet(src_addr, addrlen, ia);
                    }
                }
                Ok(n)
            }
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_shutdown(&mut self, sockfd: i32, how: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::UnixSock { id } => {
                self.unix_socks.shutdown(id, how)?;
                Ok(0)
            }
            FdKind::InetSock { id } => {
                self.inet_socks.shutdown(id, how).map_err(net_to_errno)?;
                Ok(0)
            }
            FdKind::NetlinkSock { .. } => Ok(0),
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_getsockname(&mut self, sockfd: i32, addr: usize, addrlen: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if addr == 0 || addrlen == 0 {
            return Err(Errno::EFAULT);
        }
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::UnixSock { id } => {
                let path = self.unix_socks.getsockname(id)?;
                self.write_sockaddr_un(addr, addrlen, path.as_deref())?;
                Ok(0)
            }
            FdKind::NetlinkSock { id } => {
                let (pid, groups) = self.netlink_socks.getsockname(id).map_err(net_to_errno)?;
                let mut raw = [0u8; 12];
                raw[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
                raw[4..8].copy_from_slice(&pid.to_ne_bytes());
                raw[8..12].copy_from_slice(&groups.to_ne_bytes());
                let cur_len: u32 = uaccess::read_user_val(addrlen)?;
                let w = (cur_len as usize).min(raw.len());
                uaccess::copy_to_user(addr, &raw[..w])?;
                uaccess::write_user_val(addrlen, raw.len() as u32)?;
                Ok(0)
            }
            FdKind::InetSock { id } => {
                let ia = self.inet_socks.getsockname(id).map_err(net_to_errno)?;
                self.write_sockaddr_inet(addr, addrlen, ia)?;
                Ok(0)
            }
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_getpeername(&mut self, sockfd: i32, addr: usize, addrlen: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if addr == 0 || addrlen == 0 {
            return Err(Errno::EFAULT);
        }
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::UnixSock { id } => {
                let peer = self.unix_socks.getpeername(id)?;
                self.write_sockaddr_un(addr, addrlen, peer.as_deref())?;
                Ok(0)
            }
            FdKind::InetSock { id } => {
                let ia = self.inet_socks.getpeername(id).map_err(net_to_errno)?;
                self.write_sockaddr_inet(addr, addrlen, ia)?;
                Ok(0)
            }
            FdKind::NetlinkSock { .. } => Err(Errno::ENOTCONN),
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_setsockopt(
        &mut self,
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: usize,
        optlen: u32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        let mut val = [0u8; 32];
        let vlen = (optlen as usize).min(val.len());
        if vlen > 0 && optval != 0 {
            uaccess::copy_from_user(optval, &mut val[..vlen])?;
        }
        match kind {
            FdKind::UnixSock { id } => {
                self.unix_socks.setsockopt(id, level, optname, &val[..vlen])?;
                Ok(0)
            }
            FdKind::NetlinkSock { id } => {
                self.netlink_socks
                    .setsockopt(id, level, optname, &val[..vlen])
                    .map_err(net_to_errno)?;
                Ok(0)
            }
            FdKind::InetSock { id } => {
                self.inet_socks
                    .setsockopt(id, level, optname, &val[..vlen])
                    .map_err(net_to_errno)?;
                Ok(0)
            }
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_getsockopt(
        &mut self,
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: usize,
        optlen: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if optlen == 0 || optval == 0 {
            return Err(Errno::EFAULT);
        }
        let kind = match self.fds.get(sockfd as usize).and_then(|s| s.as_ref()) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        let req_len: u32 = uaccess::read_user_val(optlen)?;
        let mut out = [0u8; 32];
        let cap = (req_len as usize).min(out.len());
        let written = match kind {
            FdKind::UnixSock { id } => self.unix_socks.getsockopt(id, level, optname, &mut out[..cap])?,
            FdKind::NetlinkSock { id } => self
                .netlink_socks
                .getsockopt(id, level, optname, &mut out[..cap])
                .map_err(net_to_errno)?,
            FdKind::InetSock { id } => self
                .inet_socks
                .getsockopt(id, level, optname, &mut out[..cap])
                .map_err(net_to_errno)?,
            _ => return Err(Errno::ENOTSOCK),
        };
        uaccess::copy_to_user(optval, &out[..written])?;
        uaccess::write_user_val(optlen, written as u32)?;
        Ok(0)
    }

    fn sys_sendmsg(&mut self, sockfd: i32, msg: usize, flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if msg == 0 {
            return Err(Errno::EFAULT);
        }
        let kind = match self.fds.get(sockfd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        let mut hdr = [0u8; 56];
        uaccess::copy_from_user(msg, &mut hdr)?;
        let msg_name = u64::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let msg_namelen = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        let msg_iov = u64::from_ne_bytes([hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23]]) as usize;
        let msg_iovlen = u64::from_ne_bytes([hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31]]) as usize;
        let mut combined = Vec::new();
        for i in 0..msg_iovlen.min(64) {
            let addr = msg_iov
                .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
                .ok_or(Errno::EFAULT)?;
            let vec: IoVec = uaccess::read_user_val(addr)?;
            if vec.iov_len > 0 {
                let start = combined.len();
                let take = vec.iov_len.min(8192usize.saturating_sub(start));
                combined.resize(start + take, 0);
                uaccess::copy_from_user(vec.iov_base, &mut combined[start..])?;
            }
        }
        match kind {
            FdKind::UnixSock { id } => {
                let dest = if msg_name != 0 && msg_namelen >= 3 {
                    Some(self.read_sockaddr_un_path(msg_name, msg_namelen)?)
                } else {
                    None
                };
                self.unix_socks
                    .sendto(id, &combined, dest.as_deref(), flags)
            }
            FdKind::NetlinkSock { id } => self
                .netlink_socks
                .send(id, &combined)
                .map_err(net_to_errno),
            FdKind::InetSock { id } => {
                let dest = if msg_name != 0 && msg_namelen > 0 {
                    let sa_len = (msg_namelen as usize).min(28);
                    let mut raw = [0u8; 28];
                    uaccess::copy_from_user(msg_name, &mut raw[..sa_len])?;
                    Some(InetAddr::parse_sockaddr(&raw[..sa_len]).map_err(net_to_errno)?)
                } else {
                    None
                };
                self.inet_socks
                    .sendto(id, &combined, dest, flags)
                    .map_err(net_to_errno)
            }
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn sys_recvmsg(&mut self, sockfd: i32, msg: usize, flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if msg == 0 {
            return Err(Errno::EFAULT);
        }
        let kind = match self.fds.get(sockfd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        let mut hdr = [0u8; 56];
        uaccess::copy_from_user(msg, &mut hdr)?;
        let msg_name = u64::from_ne_bytes([hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        let mut msg_namelen = u32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        let msg_iov = u64::from_ne_bytes([hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23]]) as usize;
        let msg_iovlen = u64::from_ne_bytes([hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31]]) as usize;
        if msg_iovlen == 0 {
            hdr[40..52].fill(0);
            uaccess::copy_to_user(msg, &hdr)?;
            return Ok(0);
        }
        let vec: IoVec = uaccess::read_user_val(msg_iov)?;
        if vec.iov_base == 0 && vec.iov_len > 0 {
            return Err(Errno::EFAULT);
        }
        let mut out_flags: i32 = 0;
        let n = match kind {
            FdKind::UnixSock { id } => {
                let mut tmp = alloc::vec![0u8; vec.iov_len.min(8192)];
                let (n, peer) = self.unix_socks.recvfrom(id, &mut tmp, flags)?;
                let copy_n = n.min(tmp.len());
                if copy_n > 0 {
                    uaccess::copy_to_user(vec.iov_base, &tmp[..copy_n])?;
                }
                if msg_name != 0 {
                    let mut raw = [0u8; 110];
                    raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
                    let total = if let Some(p) = peer.as_deref() {
                        let plen = p.len().min(MAX_UNIX_PATH);
                        raw[2..2 + plen].copy_from_slice(&p[..plen]);
                        if !p.is_empty() && p[0] != 0 && plen < MAX_UNIX_PATH {
                            2 + plen + 1
                        } else {
                            2 + plen
                        }
                    } else {
                        2
                    };
                    let w = (msg_namelen as usize).min(total);
                    uaccess::copy_to_user(msg_name, &raw[..w])?;
                    msg_namelen = total as u32;
                }
                n
            }
            FdKind::NetlinkSock { id } => {
                let mut tmp = alloc::vec![0u8; vec.iov_len.min(8192)];
                let (n, pid, groups) = self
                    .netlink_socks
                    .recv(id, &mut tmp, flags)
                    .map_err(net_to_errno)?;
                let copy_n = n.min(tmp.len());
                if copy_n > 0 {
                    uaccess::copy_to_user(vec.iov_base, &tmp[..copy_n])?;
                }
                if n > vec.iov_len {
                    out_flags |= 0x20; // MSG_TRUNC
                }
                if msg_name != 0 {
                    let mut raw = [0u8; 12];
                    raw[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
                    raw[4..8].copy_from_slice(&pid.to_ne_bytes());
                    raw[8..12].copy_from_slice(&groups.to_ne_bytes());
                    let w = (msg_namelen as usize).min(raw.len());
                    uaccess::copy_to_user(msg_name, &raw[..w])?;
                    msg_namelen = raw.len() as u32;
                }
                n
            }
            FdKind::InetSock { id } => {
                let mut tmp = alloc::vec![0u8; vec.iov_len.min(8192)];
                let (n, peer) = self
                    .inet_socks
                    .recvfrom(id, &mut tmp, flags)
                    .map_err(net_to_errno)?;
                let copy_n = n.min(tmp.len());
                if copy_n > 0 {
                    uaccess::copy_to_user(vec.iov_base, &tmp[..copy_n])?;
                }
                if msg_name != 0 {
                    if let Some(ia) = peer {
                        let mut raw = [0u8; 28];
                        let total = ia.write_sockaddr(&mut raw);
                        let w = (msg_namelen as usize).min(total);
                        uaccess::copy_to_user(msg_name, &raw[..w])?;
                        msg_namelen = total as u32;
                    }
                }
                n
            }
            _ => return Err(Errno::ENOTSOCK),
        };
        hdr[8..12].copy_from_slice(&msg_namelen.to_ne_bytes());
        hdr[40..48].fill(0); // msg_controllen = 0
        hdr[48..52].copy_from_slice(&out_flags.to_ne_bytes());
        uaccess::copy_to_user(msg, &hdr)?;
        Ok(n)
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
            SYS_FTRUNCATE_NR => self.sys_ftruncate(args[0] as i32, args[1] as isize),
            SYS_UMASK => self.sys_umask(args[0] as u32),
            SYS_PERSONALITY => self.sys_personality(args[0] as u64),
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
        mode: u32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.resolve_at(dirfd, pathname)?;
        let fd_flags = if (flags & O_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = flags & (O_NONBLOCK | O_APPEND);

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
            let nofollow = (flags & O_NOFOLLOW) != 0;
            let stat_res = if nofollow { vfs.lstat(&path) } else { vfs.stat(&path) };
            match stat_res {
                Ok(st) => {
                    if nofollow && st.kind == NodeKind::Symlink {
                        return Err(Errno::ELOOP);
                    }
                    if (flags & O_CREAT) != 0 && (flags & O_EXCL) != 0 {
                        return Err(Errno::EEXIST);
                    }
                    if (flags & O_DIRECTORY) != 0 && st.kind != NodeKind::Directory {
                        return Err(Errno::ENOTDIR);
                    }
                    if (flags & O_TRUNC) != 0 && st.kind == NodeKind::Regular {
                        vfs.truncate(&path, 0).map_err(vfs_to_errno)?;
                    }
                    let fd = self.alloc_fd_from(
                        0,
                        FdKind::VfsFile { path, offset: 0 },
                        fd_flags,
                        status_flags,
                    )?;
                    return Ok(fd as usize);
                }
                Err(VfsError::NotFound) if (flags & O_CREAT) != 0 => {
                    let create_mode = (mode & 0o7777) & !self.umask;
                    let excl = (flags & O_EXCL) != 0;
                    vfs.create(&path, create_mode, excl).map_err(vfs_to_errno)?;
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
        if matches!(path.as_str(), "/proc/self/fd/0" | "/proc/self/fd/1" | "/proc/self/fd/2") {
            let target = b"/dev/console";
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
            match vfs.readlink(&path) {
                Ok(target) => {
                    let bytes = target.as_bytes();
                    let n = bytes.len().min(bufsiz);
                    if n > 0 {
                        if buf == 0 {
                            return Err(Errno::EFAULT);
                        }
                        uaccess::copy_to_user(buf, &bytes[..n])?;
                    }
                    return Ok(n);
                }
                Err(VfsError::NotFound) => {}
                Err(e) => return Err(vfs_to_errno(e)),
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
            let vst_res = if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
                vfs.lstat(&path)
            } else {
                vfs.stat(&path)
            };
            if let Ok(vst) = vst_res {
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
                st.st_nlink = vst.nlink.max(1);
                st.st_uid = vst.uid;
                st.st_gid = vst.gid;
                st.st_rdev = vst.rdev;
                st.st_size = vst.size as i64;
                st.st_blocks = vst.size.div_ceil(512) as i64;
                st.st_atime = vst.atime_sec as i64;
                st.st_atime_nsec = vst.atime_nsec as i64;
                st.st_mtime = vst.mtime_sec as i64;
                st.st_mtime_nsec = vst.mtime_nsec as i64;
                st.st_ctime = vst.ctime_sec as i64;
                st.st_ctime_nsec = vst.ctime_nsec as i64;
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
        let idx = resource as usize;
        if idx >= RLIM_NLIMITS {
            return Err(Errno::EINVAL);
        }
        uaccess::write_user_val(rlim, self.posix.rlimits[idx])?;
        Ok(0)
    }

    fn sys_setrlimit(&mut self, resource: u32, rlim: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if rlim == 0 {
            return Err(Errno::EFAULT);
        }
        let idx = resource as usize;
        if idx >= RLIM_NLIMITS {
            return Err(Errno::EINVAL);
        }
        let new_lim: Rlimit = uaccess::read_user_val(rlim)?;
        if new_lim.rlim_cur > new_lim.rlim_max {
            return Err(Errno::EINVAL);
        }
        if self.euid != 0 && new_lim.rlim_max > self.posix.rlimits[idx].rlim_max {
            return Err(Errno::EPERM);
        }
        self.posix.rlimits[idx] = new_lim;
        Ok(0)
    }

    fn sys_prlimit64(
        &mut self,
        pid: i32,
        resource: u32,
        new_limit: usize,
        old_limit: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if pid != 0 && pid as u64 != self.pid {
            return Err(Errno::ESRCH);
        }
        if old_limit != 0 {
            self.sys_getrlimit(resource, old_limit)?;
        }
        if new_limit != 0 {
            self.sys_setrlimit(resource, new_limit)?;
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
        how: i32,
        set: usize,
        oldset: usize,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if sigsetsize != 8 && sigsetsize != 0 {
            return Err(Errno::EINVAL);
        }
        let prev = self.posix.sig_mask;
        if set != 0 && sigsetsize == 8 {
            let val: u64 = uaccess::read_user_val(set)?;
            // SIGKILL (9) and SIGSTOP (19) can never be blocked.
            let unblockable = (1u64 << 8) | (1u64 << 18);
            match how {
                SIG_BLOCK => self.posix.sig_mask = (prev | val) & !unblockable,
                SIG_UNBLOCK => self.posix.sig_mask = prev & !val,
                SIG_SETMASK => self.posix.sig_mask = val & !unblockable,
                _ => return Err(Errno::EINVAL),
            }
        }
        if oldset != 0 && sigsetsize == 8 {
            uaccess::write_user_val(oldset, prev)?;
        }
        Ok(0)
    }

    fn sys_sigaltstack(&mut self, ss: usize, old_ss: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if old_ss != 0 {
            uaccess::write_user_val(old_ss, self.posix.sig_altstack)?;
        }
        if ss != 0 {
            let next: SigAltStack = uaccess::read_user_val(ss)?;
            self.posix.sig_altstack = next;
        }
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
                if let Some(vst) = self.vfs.as_ref().and_then(|v| v.stat("/dev/console").ok()) {
                    st.st_ino = vst.ino;
                    st.st_mode = 0o020_000 | (vst.mode & 0o7777);
                    st.st_rdev = vst.rdev;
                } else {
                    st.st_ino = (fd + 1) as u64;
                    st.st_mode = 0o020_666; // S_IFCHR | 0666
                    st.st_rdev = 0x0501; // /dev/console (5, 1)
                }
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
            FdKind::NetlinkSock { id } => {
                st.st_ino = 4100 + *id as u64;
                st.st_mode = 0o140_777; // S_IFSOCK | 0777
            }
            FdKind::InetSock { id } => {
                st.st_ino = 4200 + *id as u64;
                st.st_mode = 0o140_777; // S_IFSOCK | 0777
            }
            FdKind::EventFd { id } => {
                st.st_ino = 4300 + *id as u64;
                st.st_mode = 0o010_600;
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
                st.st_nlink = vst.nlink.max(1);
                st.st_uid = vst.uid;
                st.st_gid = vst.gid;
                st.st_rdev = vst.rdev;
                st.st_size = vst.size as i64;
                st.st_blocks = vst.size.div_ceil(512) as i64;
                st.st_atime = vst.atime_sec as i64;
                st.st_atime_nsec = vst.atime_nsec as i64;
                st.st_mtime = vst.mtime_sec as i64;
                st.st_mtime_nsec = vst.mtime_nsec as i64;
                st.st_ctime = vst.ctime_sec as i64;
                st.st_ctime_nsec = vst.ctime_nsec as i64;
            }
        }
        uaccess::write_user_val(statbuf, st)?;
        Ok(0)
    }

    fn sys_uname(&mut self, buf: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let mut uts = UtsName::default();
        write_default_utsname(&mut uts);
        UtsName::copy_field(&mut uts.nodename, &self.posix.hostname);
        UtsName::copy_field(&mut uts.domainname, &self.posix.domainname);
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
                if path == "/dev/tty" || path == "/dev/console" {
                    return self.tty_ioctl(fd, cmd, arg);
                }
                match cmd {
                    FIOCLEX => {
                        if let Some(Some(entry)) = self.fds.get_mut(fd as usize) {
                            entry.fd_flags |= FD_CLOEXEC;
                        }
                        Ok(0)
                    }
                    FIONCLEX => {
                        if let Some(Some(entry)) = self.fds.get_mut(fd as usize) {
                            entry.fd_flags &= !FD_CLOEXEC;
                        }
                        Ok(0)
                    }
                    FIONBIO => {
                        if arg == 0 {
                            return Err(Errno::EFAULT);
                        }
                        let on: i32 = uaccess::read_user_val(arg)?;
                        if let Some(Some(entry)) = self.fds.get_mut(fd as usize) {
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
                        let avail = self.fd_bytes_available(fd).unwrap_or(0);
                        uaccess::write_user_val(arg, avail as i32)?;
                        Ok(0)
                    }
                    _ => {
                        let vfs = self.vfs.as_ref().ok_or(Errno::ENOTTY)?;
                        vfs.ioctl(&path, cmd, arg)
                            .map(|v| v as usize)
                            .map_err(vfs_to_errno)
                    }
                }
            }
            FdKind::Stdin | FdKind::Stdout | FdKind::Stderr => self.tty_ioctl(fd, cmd, arg),
            _ => match cmd {
                FIOCLEX => {
                    if let Some(Some(entry)) = self.fds.get_mut(fd as usize) {
                        entry.fd_flags |= FD_CLOEXEC;
                    }
                    Ok(0)
                }
                FIONCLEX => {
                    if let Some(Some(entry)) = self.fds.get_mut(fd as usize) {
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
                    let kind_copy = if let Some(Some(entry)) = self.fds.get_mut(fd as usize) {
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
                            let _ = self.unix_socks.set_nonblock(id, nb);
                        }
                        Some(FdKind::NetlinkSock { id }) => {
                            let _ = self.netlink_socks.set_nonblock(id, nb);
                        }
                        Some(FdKind::InetSock { id }) => {
                            let _ = self.inet_socks.set_nonblock(id, nb);
                        }
                        _ => {}
                    }
                    Ok(0)
                }
                FIONREAD => {
                    if arg == 0 {
                        return Err(Errno::EFAULT);
                    }
                    let avail = self.fd_bytes_available(fd).unwrap_or(0);
                    uaccess::write_user_val(arg, avail as i32)?;
                    Ok(0)
                }
                c if matches!(kind, FdKind::UnixSock { .. } | FdKind::NetlinkSock { .. } | FdKind::InetSock { .. }) => {
                    self.socket_ioctl(c, arg)
                }
                _ => Err(Errno::ENOTTY),
            },
        }
    }

    fn sys_eventfd2(&mut self, initval: u32, flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if (flags & !(EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE)) != 0 {
            return Err(Errno::EINVAL);
        }
        let fd_flags = if (flags & EFD_CLOEXEC) != 0 { FD_CLOEXEC } else { 0 };
        let status_flags = flags & EFD_NONBLOCK;
        let semaphore = (flags & EFD_SEMAPHORE) != 0;
        let id = self.posix.create_eventfd(initval, semaphore)?;
        match self.alloc_fd_from(0, FdKind::EventFd { id }, fd_flags, status_flags) {
            Ok(fd) => Ok(fd as usize),
            Err(e) => {
                self.posix.close_eventfd(id);
                Err(e)
            }
        }
    }

    fn sys_flock(&mut self, fd: i32, operation: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 || self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
            return Err(Errno::EBADF);
        }
        let op = operation & !LOCK_NB;
        if !matches!(op, LOCK_SH | LOCK_EX | LOCK_UN) {
            return Err(Errno::EINVAL);
        }
        Ok(0)
    }

    fn sys_ftruncate(&mut self, fd: i32, length: isize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if length < 0 {
            return Err(Errno::EINVAL);
        }
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        self.ftruncate_fd(fd, length as usize)
    }

    fn sys_fallocate(&mut self, fd: i32, mode: i32, offset: isize, len: isize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if offset < 0 || len <= 0 {
            return Err(Errno::EINVAL);
        }
        let kind = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::Memfd { id, .. } => {
                let end = (offset as usize)
                    .checked_add(len as usize)
                    .ok_or(Errno::EFBIG)?;
                let cur = self.memfds.size(id)?;
                if end > cur {
                    self.memfds.truncate(id, end)?;
                }
                Ok(0)
            }
            FdKind::VfsFile { path, .. } => {
                if mode != 0 && mode != 1 {
                    return Err(Errno::EOPNOTSUPP);
                }
                let end = (offset as u64)
                    .checked_add(len as u64)
                    .ok_or(Errno::EFBIG)?;
                let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
                let cur = vfs.stat(&path).map_err(vfs_to_errno)?.size;
                // mode == 0 grows the file; mode == 1 (FALLOC_FL_KEEP_SIZE) keeps logical size.
                if mode == 0 && end > cur {
                    vfs.truncate(&path, end).map_err(vfs_to_errno)?;
                }
                Ok(0)
            }
            FdKind::Ext4File { .. } => Err(Errno::EROFS),
            _ => Err(Errno::EOPNOTSUPP),
        }
    }

    fn sys_fchdir(&mut self, fd: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let path = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(FdEntry {
                kind: FdKind::VfsFile { path, .. },
                ..
            }) => path.clone(),
            Some(_) => return Err(Errno::ENOTDIR),
            None => return Err(Errno::EBADF),
        };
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

    fn sys_chroot(&mut self, ptr: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if self.euid != 0 {
            return Err(Errno::EPERM);
        }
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
        self.posix.root_dir = path;
        Ok(0)
    }

    fn sys_readv(&mut self, fd: i32, iov: usize, iovcnt: i32) -> Result<usize, Errno> {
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
            let n = self.sys_read(fd, vec.iov_base, vec.iov_len)?;
            total = total.saturating_add(n);
            if n < vec.iov_len {
                break;
            }
        }
        Ok(total)
    }

    fn sys_pwrite64(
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
        let kind = match self.fds.get(fd as usize).and_then(Option::as_ref) {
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
                FdKind::Memfd { id, .. } => self.memfds.write(*id, cur_off as usize, chunk)?,
                FdKind::VfsFile { path, .. } => {
                    let vfs = self.vfs.as_ref().ok_or(Errno::ENOSYS)?;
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

    fn sys_preadv(
        &mut self,
        fd: i32,
        iov: usize,
        iovcnt: i32,
        offset: isize,
        _flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if offset < -1 || !(0..=1024).contains(&iovcnt) {
            return Err(Errno::EINVAL);
        }
        if offset == -1 {
            return self.sys_readv(fd, iov, iovcnt);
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
            let n = self.sys_pread64(fd, vec.iov_base, vec.iov_len, cur)?;
            total = total.saturating_add(n);
            cur = cur.saturating_add(n as isize);
            if n < vec.iov_len {
                break;
            }
        }
        Ok(total)
    }

    fn sys_pwritev(
        &mut self,
        fd: i32,
        iov: usize,
        iovcnt: i32,
        offset: isize,
        _flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if offset < -1 || !(0..=1024).contains(&iovcnt) {
            return Err(Errno::EINVAL);
        }
        if offset == -1 {
            return self.sys_writev(fd, iov, iovcnt);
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
            let n = self.sys_pwrite64(fd, vec.iov_base, vec.iov_len, cur)?;
            total = total.saturating_add(n);
            cur = cur.saturating_add(n as isize);
            if n < vec.iov_len {
                break;
            }
        }
        Ok(total)
    }

    fn sys_sendfile(
        &mut self,
        out_fd: i32,
        in_fd: i32,
        offset: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        self.copy_between_fds(in_fd, offset, out_fd, 0, count)
    }

    fn sys_copy_file_range(
        &mut self,
        fd_in: i32,
        off_in: usize,
        fd_out: i32,
        off_out: usize,
        len: usize,
        flags: u32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if flags != 0 {
            return Err(Errno::EINVAL);
        }
        self.copy_between_fds(fd_in, off_in, fd_out, off_out, len)
    }

    fn sys_ppoll(
        &mut self,
        fds: usize,
        nfds: usize,
        tmo_p: usize,
        sigmask: usize,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if nfds > 1024 {
            return Err(Errno::EINVAL);
        }
        if fds == 0 && nfds > 0 {
            return Err(Errno::EFAULT);
        }
        let saved_mask = if sigmask != 0 && sigsetsize == 8 {
            let prev = self.posix.sig_mask;
            let next: u64 = uaccess::read_user_val(sigmask)?;
            self.posix.sig_mask = next;
            Some(prev)
        } else {
            None
        };
        let deadline_ns: Option<u64> = if tmo_p != 0 {
            let ts: Timespec = uaccess::read_user_val(tmo_p)?;
            if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
                if let Some(prev) = saved_mask {
                    self.posix.sig_mask = prev;
                }
                return Err(Errno::EINVAL);
            }
            let dur_ns = (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64);
            Some(timer::uptime_ns().saturating_add(dur_ns))
        } else {
            None
        };
        let wait_enabled = self.serial_shell && usermode::is_user_mode_active();
        let ready = loop {
            let mut ready = 0usize;
            let mut watches_stdin = false;
            for i in 0..nfds {
                let addr = fds
                    .checked_add(i.checked_mul(size_of::<PollFd>()).ok_or(Errno::EFAULT)?)
                    .ok_or(Errno::EFAULT)?;
                let mut pfd: PollFd = uaccess::read_user_val(addr)?;
                if pfd.fd >= 0 && self.fd_is_tty_in(pfd.fd) && (pfd.events & POLLIN) != 0 {
                    watches_stdin = true;
                }
                pfd.revents = if pfd.fd < 0 {
                    0
                } else {
                    self.fd_poll_events(pfd.fd, pfd.events)
                };
                if pfd.revents != 0 {
                    ready += 1;
                }
                uaccess::write_user_val(addr, pfd)?;
            }
            if ready > 0 || !wait_enabled {
                break ready;
            }
            if let Some(deadline) = deadline_ns {
                if timer::uptime_ns() >= deadline {
                    break ready;
                }
            } else if !watches_stdin {
                // Avoid single-core infinite spin when no console input fd is being polled.
                break ready;
            }
            if watches_stdin {
                let _ = self.stdin_has_byte();
            }
            core::hint::spin_loop();
        };
        if let Some(prev) = saved_mask {
            self.posix.sig_mask = prev;
        }
        Ok(ready)
    }

    fn sys_pselect6(
        &mut self,
        nfds: i32,
        readfds: usize,
        writefds: usize,
        exceptfds: usize,
        timeout: usize,
        _sigmask: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if !(0..=1024).contains(&nfds) {
            return Err(Errno::EINVAL);
        }
        let nbytes = (nfds as usize).div_ceil(8).clamp(8, 128);
        let mut rbits = [0u8; 128];
        let mut wbits = [0u8; 128];
        if readfds != 0 {
            uaccess::copy_from_user(readfds, &mut rbits[..nbytes])?;
        }
        if writefds != 0 {
            uaccess::copy_from_user(writefds, &mut wbits[..nbytes])?;
        }
        let mut rout = [0u8; 128];
        let mut wout = [0u8; 128];
        let mut ready = 0usize;
        for fd in 0..(nfds as usize) {
            let byte = fd / 8;
            let bit = 1u8 << (fd % 8);
            let want_r = readfds != 0 && (rbits[byte] & bit) != 0;
            let want_w = writefds != 0 && (wbits[byte] & bit) != 0;
            if !want_r && !want_w {
                continue;
            }
            let req = (if want_r { POLLIN } else { 0 }) | (if want_w { POLLOUT } else { 0 });
            let rev = self.fd_poll_events(fd as i32, req);
            if (rev & POLLNVAL) != 0 {
                return Err(Errno::EBADF);
            }
            if want_r && (rev & (POLLIN | POLLHUP)) != 0 {
                rout[byte] |= bit;
                ready += 1;
            }
            if want_w && (rev & POLLOUT) != 0 {
                wout[byte] |= bit;
                ready += 1;
            }
        }
        if readfds != 0 {
            uaccess::copy_to_user(readfds, &rout[..nbytes])?;
        }
        if writefds != 0 {
            uaccess::copy_to_user(writefds, &wout[..nbytes])?;
        }
        if exceptfds != 0 {
            let zeros = [0u8; 128];
            uaccess::copy_to_user(exceptfds, &zeros[..nbytes])?;
        }
        if ready == 0 && timeout != 0 {
            let ts: Timespec = uaccess::read_user_val(timeout)?;
            if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
                return Err(Errno::EINVAL);
            }
            let us = (ts.tv_sec as u64)
                .saturating_mul(1_000_000)
                .saturating_add((ts.tv_nsec as u64) / 1_000)
                .min(50_000);
            if us > 0 {
                timer::delay_us(us);
            }
        }
        Ok(ready)
    }

    fn sys_statx(
        &mut self,
        dirfd: i32,
        pathname: usize,
        flags: i32,
        _mask: u32,
        statxbuf: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if statxbuf == 0 {
            return Err(Errno::EFAULT);
        }
        let st = if (flags & AT_EMPTY_PATH) != 0 && pathname != 0 {
            let p = self.read_cstr(pathname, 256)?;
            if p.is_empty() {
                self.stat_fd_kernel(dirfd)?
            } else {
                self.stat_path_kernel(dirfd, pathname, flags)?
            }
        } else {
            self.stat_path_kernel(dirfd, pathname, flags)?
        };
        let stx = Statx {
            stx_mask: STATX_BASIC_STATS,
            stx_blksize: st.st_blksize.max(0) as u32,
            stx_nlink: st.st_nlink,
            stx_uid: st.st_uid,
            stx_gid: st.st_gid,
            stx_mode: st.st_mode as u16,
            stx_ino: st.st_ino,
            stx_size: st.st_size.max(0) as u64,
            stx_blocks: st.st_blocks.max(0) as u64,
            stx_atime: StatxTimestamp {
                tv_sec: st.st_atime,
                tv_nsec: st.st_atime_nsec.max(0) as u32,
                _reserved: 0,
            },
            stx_ctime: StatxTimestamp {
                tv_sec: st.st_ctime,
                tv_nsec: st.st_ctime_nsec.max(0) as u32,
                _reserved: 0,
            },
            stx_mtime: StatxTimestamp {
                tv_sec: st.st_mtime,
                tv_nsec: st.st_mtime_nsec.max(0) as u32,
                _reserved: 0,
            },
            stx_rdev_major: ((st.st_rdev >> 8) & 0xff) as u32,
            stx_rdev_minor: (st.st_rdev & 0xff) as u32,
            stx_dev_major: ((st.st_dev >> 8) & 0xff) as u32,
            stx_dev_minor: (st.st_dev & 0xff) as u32,
            ..Statx::default()
        };
        uaccess::write_user_val(statxbuf, stx)?;
        Ok(0)
    }

    fn sys_mkdirat(&mut self, dirfd: i32, pathname: usize, mode: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.resolve_at(dirfd, pathname)?;
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        if vfs.lstat(&path).is_ok() {
            return Err(Errno::EEXIST);
        }
        vfs.mkdir(&path, (mode & 0o7777) & !self.umask)
            .map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_unlinkat(&mut self, dirfd: i32, pathname: usize, flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if (flags & !AT_REMOVEDIR) != 0 {
            return Err(Errno::EINVAL);
        }
        let path = self.resolve_at(dirfd, pathname)?;
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        if (flags & AT_REMOVEDIR) != 0 {
            vfs.rmdir(&path).map_err(vfs_to_errno)?;
        } else {
            vfs.unlink(&path).map_err(vfs_to_errno)?;
        }
        Ok(0)
    }

    fn sys_renameat2(
        &mut self,
        olddirfd: i32,
        oldpath: usize,
        newdirfd: i32,
        newpath: usize,
        flags: u32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if (flags & !RENAME_NOREPLACE) != 0 {
            return Err(Errno::EINVAL);
        }
        let old = self.resolve_at(olddirfd, oldpath)?;
        let new = self.resolve_at(newdirfd, newpath)?;
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        if (flags & RENAME_NOREPLACE) != 0 && vfs.lstat(&new).is_ok() {
            return Err(Errno::EEXIST);
        }
        vfs.rename(&old, &new).map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_symlinkat(
        &mut self,
        target: usize,
        newdirfd: i32,
        linkpath: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let tgt = self.read_cstr(target, 256)?;
        if tgt.is_empty() {
            return Err(Errno::ENOENT);
        }
        let link = self.resolve_at(newdirfd, linkpath)?;
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.symlink(&tgt, &link).map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_linkat(
        &mut self,
        olddirfd: i32,
        oldpath: usize,
        newdirfd: i32,
        newpath: usize,
        _flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let old = self.resolve_at(olddirfd, oldpath)?;
        let new = self.resolve_at(newdirfd, newpath)?;
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.link(&old, &new).map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_mknodat(
        &mut self,
        dirfd: i32,
        pathname: usize,
        mode: u32,
        dev: u64,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.resolve_at(dirfd, pathname)?;
        let kind = match mode & S_IFMT {
            0 | S_IFREG => NodeKind::Regular,
            S_IFIFO => NodeKind::Fifo,
            S_IFCHR => NodeKind::CharDevice,
            S_IFBLK => NodeKind::BlockDevice,
            S_IFSOCK => NodeKind::Socket,
            S_IFDIR => NodeKind::Directory,
            _ => return Err(Errno::EINVAL),
        };
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.mknod(&path, kind, (mode & 0o7777) & !self.umask, dev)
            .map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_truncate(&mut self, path: usize, length: isize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if length < 0 {
            return Err(Errno::EINVAL);
        }
        let p = self.resolve_at(AT_FDCWD, path)?;
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.truncate(&p, length as u64).map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_fchmod(&mut self, fd: i32, mode: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(FdEntry { kind: FdKind::VfsFile { path, .. }, .. }) => path.clone(),
            Some(FdEntry { kind: FdKind::Ext4File { .. }, .. }) => return Err(Errno::EROFS),
            Some(_) => return Ok(0),
            None => return Err(Errno::EBADF),
        };
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.chmod(&path, mode & 0o7777).map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_fchmodat(
        &mut self,
        dirfd: i32,
        pathname: usize,
        mode: u32,
        _flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = self.resolve_at(dirfd, pathname)?;
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.chmod(&path, mode & 0o7777).map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_fchown(&mut self, fd: i32, owner: u32, group: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(FdEntry { kind: FdKind::VfsFile { path, .. }, .. }) => path.clone(),
            Some(FdEntry { kind: FdKind::Ext4File { .. }, .. }) => return Err(Errno::EROFS),
            Some(_) => return Ok(0),
            None => return Err(Errno::EBADF),
        };
        let uid = (owner != u32::MAX).then_some(owner);
        let gid = (group != u32::MAX).then_some(group);
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.chown(&path, uid, gid).map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_fchownat(
        &mut self,
        dirfd: i32,
        pathname: usize,
        owner: u32,
        group: u32,
        flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if (flags & AT_EMPTY_PATH) != 0 && pathname != 0 {
            let p = self.read_cstr(pathname, 256)?;
            if p.is_empty() {
                return self.sys_fchown(dirfd, owner, group);
            }
        }
        let path = self.resolve_at(dirfd, pathname)?;
        let uid = (owner != u32::MAX).then_some(owner);
        let gid = (group != u32::MAX).then_some(group);
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
            vfs.lchown(&path, uid, gid).map_err(vfs_to_errno)?;
        } else {
            vfs.chown(&path, uid, gid).map_err(vfs_to_errno)?;
        }
        Ok(0)
    }

    fn sys_utimensat(
        &mut self,
        dirfd: i32,
        pathname: usize,
        times: usize,
        flags: i32,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let path = if pathname == 0 {
            match self.fds.get(dirfd as usize).and_then(Option::as_ref) {
                Some(FdEntry { kind: FdKind::VfsFile { path, .. }, .. }) => path.clone(),
                Some(_) => return Ok(0),
                None => return Err(Errno::EBADF),
            }
        } else {
            let _ = flags;
            self.resolve_at(dirfd, pathname)?
        };
        let now_ns = timer::uptime_ns();
        let now = (now_ns / 1_000_000_000, now_ns % 1_000_000_000);
        let (atime, mtime) = if times == 0 {
            (Some(now), Some(now))
        } else {
            let ts: [Timespec; 2] = uaccess::read_user_val(times)?;
            let parse_one = |t: Timespec| -> Result<Option<(u64, u64)>, Errno> {
                if t.tv_nsec == UTIME_OMIT {
                    Ok(None)
                } else if t.tv_nsec == UTIME_NOW {
                    Ok(Some(now))
                } else if t.tv_sec < 0 || t.tv_nsec < 0 || t.tv_nsec >= 1_000_000_000 {
                    Err(Errno::EINVAL)
                } else {
                    Ok(Some((t.tv_sec as u64, t.tv_nsec as u64)))
                }
            };
            (parse_one(ts[0])?, parse_one(ts[1])?)
        };
        let vfs = self.vfs.as_ref().ok_or(Errno::EROFS)?;
        vfs.utimes(&path, atime, mtime).map_err(vfs_to_errno)?;
        Ok(0)
    }

    fn sys_statfs(&mut self, path: usize, buf: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 {
            return Err(Errno::EFAULT);
        }
        let p = self.resolve_at(AT_FDCWD, path)?;
        let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
        let sf = vfs.statfs(&p).map_err(vfs_to_errno)?;
        let out = StatFs {
            f_type: sf.fs_type,
            f_bsize: sf.block_size,
            f_blocks: sf.blocks,
            f_bfree: sf.bfree,
            f_bavail: sf.bavail,
            f_files: sf.files,
            f_ffree: sf.ffree,
            f_fsid: [0, 0],
            f_namelen: sf.namelen,
            f_frsize: sf.block_size,
            f_flags: sf.flags,
            f_spare: [0; 4],
        };
        uaccess::write_user_val(buf, out)?;
        Ok(0)
    }

    fn sys_fstatfs(&mut self, fd: i32, buf: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 {
            return Err(Errno::EFAULT);
        }
        let path = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(FdEntry { kind: FdKind::VfsFile { path, .. }, .. }) => path.clone(),
            Some(_) => String::from("/"),
            None => return Err(Errno::EBADF),
        };
        let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
        let sf = vfs.statfs(&path).map_err(vfs_to_errno)?;
        let out = StatFs {
            f_type: sf.fs_type,
            f_bsize: sf.block_size,
            f_blocks: sf.blocks,
            f_bfree: sf.bfree,
            f_bavail: sf.bavail,
            f_files: sf.files,
            f_ffree: sf.ffree,
            f_fsid: [0, 0],
            f_namelen: sf.namelen,
            f_frsize: sf.block_size,
            f_flags: sf.flags,
            f_spare: [0; 4],
        };
        uaccess::write_user_val(buf, out)?;
        Ok(0)
    }

    fn sys_syslog(&mut self, ty: i32, _bufp: usize, _len: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if ty == 10 {
            return Ok(16 * 1024);
        }
        Ok(0)
    }

    fn sys_adjtimex(&mut self, buf: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if buf == 0 {
            return Err(Errno::EFAULT);
        }
        uaccess::validate_user_range(buf, 208, true)?;
        Ok(0)
    }

    fn sys_ioprio_set(&mut self, _which: i32, _who: i32, _ioprio: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_ioprio_get(&mut self, _which: i32, _who: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_sync(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_fsync(&mut self, fd: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 || self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
            return Err(Errno::EBADF);
        }
        Ok(0)
    }

    fn sys_fdatasync(&mut self, fd: i32) -> Result<usize, Errno> {
        self.sys_fsync(fd)
    }

    fn sys_syncfs(&mut self, fd: i32) -> Result<usize, Errno> {
        self.sys_fsync(fd)
    }

    fn sys_close_range(&mut self, first: u32, last: u32, flags: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if first > last {
            return Err(Errno::EINVAL);
        }
        let cloexec_only = (flags & 4) != 0; // CLOSE_RANGE_CLOEXEC
        let start = first as usize;
        let end = (last as usize).min(self.fds.len().saturating_sub(1));
        if start <= end {
            for fd in start..=end {
                if cloexec_only {
                    if let Some(Some(entry)) = self.fds.get_mut(fd) {
                        entry.fd_flags |= FD_CLOEXEC;
                    }
                } else if let Some(entry) = self.fds.get_mut(fd).and_then(Option::take) {
                    self.drop_fd_kind(entry.kind);
                }
            }
        }
        Ok(0)
    }

    fn sys_fadvise64(&mut self, fd: i32, _offset: isize, _len: isize, _advice: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 || self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
            return Err(Errno::EBADF);
        }
        Ok(0)
    }

    fn sys_readahead(&mut self, fd: i32, _offset: isize, _count: usize) -> Result<usize, Errno> {
        self.sys_fadvise64(fd, 0, 0, 0)
    }

    fn sys_setxattr(&mut self, path: usize, name: usize, _value: usize, _size: usize, _flags: i32, _follow: bool) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let _ = self.resolve_at(AT_FDCWD, path)?;
        let _ = self.read_cstr(name, 255)?;
        Err(Errno::EOPNOTSUPP)
    }

    fn sys_fsetxattr(&mut self, fd: i32, name: usize, _value: usize, _size: usize, _flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 || self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
            return Err(Errno::EBADF);
        }
        let _ = self.read_cstr(name, 255)?;
        Err(Errno::EOPNOTSUPP)
    }

    fn sys_getxattr(&mut self, path: usize, name: usize, _value: usize, _size: usize, _follow: bool) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let p = self.resolve_at(AT_FDCWD, path)?;
        let _ = self.read_cstr(name, 255)?;
        self.ensure_path_exists(&p)?;
        Err(Errno::ENODATA)
    }

    fn sys_fgetxattr(&mut self, fd: i32, name: usize, _value: usize, _size: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 || self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
            return Err(Errno::EBADF);
        }
        let _ = self.read_cstr(name, 255)?;
        Err(Errno::ENODATA)
    }

    fn sys_listxattr(&mut self, path: usize, _list: usize, _size: usize, _follow: bool) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let p = self.resolve_at(AT_FDCWD, path)?;
        self.ensure_path_exists(&p)?;
        Ok(0)
    }

    fn sys_flistxattr(&mut self, fd: i32, _list: usize, _size: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 || self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
            return Err(Errno::EBADF);
        }
        Ok(0)
    }

    fn sys_removexattr(&mut self, path: usize, name: usize, _follow: bool) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let p = self.resolve_at(AT_FDCWD, path)?;
        let _ = self.read_cstr(name, 255)?;
        self.ensure_path_exists(&p)?;
        Err(Errno::ENODATA)
    }

    fn sys_fremovexattr(&mut self, fd: i32, name: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if fd < 0 || self.fds.get(fd as usize).and_then(Option::as_ref).is_none() {
            return Err(Errno::EBADF);
        }
        let _ = self.read_cstr(name, 255)?;
        Err(Errno::ENODATA)
    }

    fn sys_capset(&mut self, hdrp: usize, datap: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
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

    fn sys_umask(&mut self, mask: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let prev = self.umask;
        self.umask = mask & 0o777;
        Ok(prev as usize)
    }

    fn sys_personality(&mut self, persona: u64) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let prev = self.personality;
        if persona != u64::from(u32::MAX) && persona != u64::MAX {
            self.personality = persona as u32;
        }
        Ok(prev as usize)
    }

    fn sys_clock_settime(&mut self, clockid: i32, tp: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if self.euid != 0 {
            return Err(Errno::EPERM);
        }
        if clockid != CLOCK_REALTIME {
            return Err(Errno::EINVAL);
        }
        let ts: Timespec = uaccess::read_user_val(tp)?;
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }
        Ok(0)
    }

    fn sys_clock_nanosleep(
        &mut self,
        clockid: i32,
        flags: i32,
        req: usize,
        rem: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if !matches!(
            clockid,
            CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_BOOTTIME
        ) {
            return Err(Errno::EINVAL);
        }
        let ts: Timespec = uaccess::read_user_val(req)?;
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }
        let req_ns = (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64);
        let delay_ns = if (flags & TIMER_ABSTIME) != 0 {
            req_ns.saturating_sub(timer::uptime_ns())
        } else {
            req_ns
        };
        if delay_ns > 0 {
            timer::delay_us(delay_ns / 1_000);
        }
        if rem != 0 && (flags & TIMER_ABSTIME) == 0 {
            uaccess::write_user_val(rem, Timespec { tv_sec: 0, tv_nsec: 0 })?;
        }
        Ok(0)
    }

    fn sys_gettimeofday(&mut self, tv: usize, tz: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if tv != 0 {
            let ns = timer::uptime_ns();
            uaccess::write_user_val(
                tv,
                Timeval {
                    tv_sec: (ns / 1_000_000_000) as i64,
                    tv_usec: ((ns % 1_000_000_000) / 1_000) as i64,
                },
            )?;
        }
        if tz != 0 {
            uaccess::write_user_val(tz, [0i32; 2])?;
        }
        Ok(0)
    }

    fn sys_getitimer(&mut self, which: i32, curr_value: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if !(0..3).contains(&which) {
            return Err(Errno::EINVAL);
        }
        if curr_value == 0 {
            return Err(Errno::EFAULT);
        }
        uaccess::write_user_val(curr_value, self.posix.itimers[which as usize])?;
        Ok(0)
    }

    fn sys_setitimer(
        &mut self,
        which: i32,
        new_value: usize,
        old_value: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if !(0..3).contains(&which) {
            return Err(Errno::EINVAL);
        }
        let idx = which as usize;
        if old_value != 0 {
            uaccess::write_user_val(old_value, self.posix.itimers[idx])?;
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
            self.posix.itimers[idx] = v;
        }
        Ok(0)
    }

    fn sys_times(&mut self, buf: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let ticks = (timer::uptime_ms() / 10) as i64;
        if buf != 0 {
            uaccess::write_user_val(
                buf,
                Tms {
                    tms_utime: ticks,
                    tms_stime: 0,
                    tms_cutime: 0,
                    tms_cstime: 0,
                },
            )?;
        }
        Ok(ticks as usize)
    }

    fn sys_getrusage(&mut self, who: i32, usage: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if !matches!(who, -1..=1) {
            return Err(Errno::EINVAL);
        }
        if usage == 0 {
            return Err(Errno::EFAULT);
        }
        let ns = timer::uptime_ns();
        let ru = Rusage {
            ru_utime: Timeval {
                tv_sec: (ns / 1_000_000_000) as i64,
                tv_usec: ((ns % 1_000_000_000) / 1_000) as i64,
            },
            ..Rusage::default()
        };
        uaccess::write_user_val(usage, ru)?;
        Ok(0)
    }

    fn sys_getpriority(&mut self, which: i32, _who: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if !matches!(which, PRIO_PROCESS | PRIO_PGRP | PRIO_USER) {
            return Err(Errno::EINVAL);
        }
        // Linux syscall returns (20 - nice) in [1..=40].
        Ok((20 - self.posix.nice).clamp(1, 40) as usize)
    }

    fn sys_setpriority(&mut self, which: i32, _who: i32, prio: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if !matches!(which, PRIO_PROCESS | PRIO_PGRP | PRIO_USER) {
            return Err(Errno::EINVAL);
        }
        self.posix.nice = prio.clamp(-20, 19);
        Ok(0)
    }

    fn sys_setpgid(&mut self, pid: i32, pgid: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if pid != 0 && pid as u64 != self.pid {
            return Err(Errno::ESRCH);
        }
        if pgid < 0 {
            return Err(Errno::EINVAL);
        }
        self.posix.pgid = if pgid == 0 { self.pid } else { pgid as u64 };
        Ok(0)
    }

    fn sys_getpgid(&mut self, pid: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if pid != 0 && pid as u64 != self.pid {
            return Err(Errno::ESRCH);
        }
        Ok(self.posix.pgid as usize)
    }

    fn sys_getsid(&mut self, pid: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if pid != 0 && pid as u64 != self.pid {
            return Err(Errno::ESRCH);
        }
        Ok(self.posix.sid as usize)
    }

    fn sys_setsid(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        self.posix.pgid = self.pid;
        self.posix.sid = self.pid;
        self.posix.tty_pgid = self.pid;
        Ok(self.pid as usize)
    }

    fn sys_getgroups(&mut self, size: i32, list: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let n = self.posix.groups.len();
        if size == 0 {
            return Ok(n);
        }
        if size < 0 || (size as usize) < n {
            return Err(Errno::EINVAL);
        }
        if n > 0 {
            if list == 0 {
                return Err(Errno::EFAULT);
            }
            for (i, &gid) in self.posix.groups.iter().enumerate() {
                let dst = list
                    .checked_add(i.checked_mul(size_of::<u32>()).ok_or(Errno::EFAULT)?)
                    .ok_or(Errno::EFAULT)?;
                uaccess::write_user_val(dst, gid)?;
            }
        }
        Ok(n)
    }

    fn sys_setgroups(&mut self, size: i32, list: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if self.euid != 0 {
            return Err(Errno::EPERM);
        }
        if !(0..=64).contains(&size) {
            return Err(Errno::EINVAL);
        }
        let n = size as usize;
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
        self.posix.groups = next;
        Ok(0)
    }

    fn sys_setuid(&mut self, uid: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if self.euid == 0 {
            self.uid = uid;
            self.euid = uid;
            self.posix.suid = uid;
            self.posix.fsuid = uid;
            Ok(0)
        } else if uid == self.uid || uid == self.posix.suid {
            self.euid = uid;
            self.posix.fsuid = uid;
            Ok(0)
        } else {
            Err(Errno::EPERM)
        }
    }

    fn sys_setgid(&mut self, gid: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if self.euid == 0 {
            self.gid = gid;
            self.egid = gid;
            self.posix.sgid = gid;
            self.posix.fsgid = gid;
            Ok(0)
        } else if gid == self.gid || gid == self.posix.sgid {
            self.egid = gid;
            self.posix.fsgid = gid;
            Ok(0)
        } else {
            Err(Errno::EPERM)
        }
    }

    fn sys_setreuid(&mut self, ruid: u32, euid: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if ruid != u32::MAX {
            self.uid = ruid;
        }
        if euid != u32::MAX {
            self.euid = euid;
            self.posix.fsuid = euid;
        }
        Ok(0)
    }

    fn sys_setregid(&mut self, rgid: u32, egid: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if rgid != u32::MAX {
            self.gid = rgid;
        }
        if egid != u32::MAX {
            self.egid = egid;
            self.posix.fsgid = egid;
        }
        Ok(0)
    }

    fn sys_setresuid(&mut self, ruid: u32, euid: u32, suid: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if ruid != u32::MAX {
            self.uid = ruid;
        }
        if euid != u32::MAX {
            self.euid = euid;
            self.posix.fsuid = euid;
        }
        if suid != u32::MAX {
            self.posix.suid = suid;
        }
        Ok(0)
    }

    fn sys_getresuid(&mut self, ruid: usize, euid: usize, suid: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if ruid != 0 {
            uaccess::write_user_val(ruid, self.uid)?;
        }
        if euid != 0 {
            uaccess::write_user_val(euid, self.euid)?;
        }
        if suid != 0 {
            uaccess::write_user_val(suid, self.posix.suid)?;
        }
        Ok(0)
    }

    fn sys_setresgid(&mut self, rgid: u32, egid: u32, sgid: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if rgid != u32::MAX {
            self.gid = rgid;
        }
        if egid != u32::MAX {
            self.egid = egid;
            self.posix.fsgid = egid;
        }
        if sgid != u32::MAX {
            self.posix.sgid = sgid;
        }
        Ok(0)
    }

    fn sys_getresgid(&mut self, rgid: usize, egid: usize, sgid: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if rgid != 0 {
            uaccess::write_user_val(rgid, self.gid)?;
        }
        if egid != 0 {
            uaccess::write_user_val(egid, self.egid)?;
        }
        if sgid != 0 {
            uaccess::write_user_val(sgid, self.posix.sgid)?;
        }
        Ok(0)
    }

    fn sys_setfsuid(&mut self, fsuid: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let prev = self.posix.fsuid;
        if self.euid == 0 || fsuid == self.uid || fsuid == self.euid || fsuid == self.posix.suid {
            self.posix.fsuid = fsuid;
        }
        Ok(prev as usize)
    }

    fn sys_setfsgid(&mut self, fsgid: u32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        let prev = self.posix.fsgid;
        if self.euid == 0 || fsgid == self.gid || fsgid == self.egid || fsgid == self.posix.sgid {
            self.posix.fsgid = fsgid;
        }
        Ok(prev as usize)
    }

    fn sys_sethostname(&mut self, name: usize, len: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if self.euid != 0 {
            return Err(Errno::EPERM);
        }
        if len > 64 {
            return Err(Errno::EINVAL);
        }
        let mut buf = [0u8; 64];
        uaccess::copy_from_user(name, &mut buf[..len])?;
        let s = core::str::from_utf8(&buf[..len]).map_err(|_| Errno::EINVAL)?;
        self.posix.hostname.clear();
        self.posix.hostname.push_str(s);
        Ok(0)
    }

    fn sys_setdomainname(&mut self, name: usize, len: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if self.euid != 0 {
            return Err(Errno::EPERM);
        }
        if len > 64 {
            return Err(Errno::EINVAL);
        }
        let mut buf = [0u8; 64];
        uaccess::copy_from_user(name, &mut buf[..len])?;
        let s = core::str::from_utf8(&buf[..len]).map_err(|_| Errno::EINVAL)?;
        self.posix.domainname.clear();
        self.posix.domainname.push_str(s);
        Ok(0)
    }

    fn sys_getcpu(&mut self, cpu: usize, node: usize, _tcache: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if cpu != 0 {
            uaccess::write_user_val(cpu, 0u32)?;
        }
        if node != 0 {
            uaccess::write_user_val(node, 0u32)?;
        }
        Ok(0)
    }

    fn sys_sysinfo(&mut self, info: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if info == 0 {
            return Err(Errno::EFAULT);
        }
        let ps = PMM.lock().stats();
        let used = ps.reserved_bytes.saturating_add(ps.allocated_frames.saturating_mul(PAGE_SIZE as u64));
        let freeram = ps.total_ram_bytes.saturating_sub(used);
        let si = Sysinfo {
            uptime: (timer::uptime_ns() / 1_000_000_000) as i64,
            loads: [0; 3],
            totalram: ps.total_ram_bytes,
            freeram,
            sharedram: 0,
            bufferram: 0,
            totalswap: 0,
            freeswap: 0,
            procs: 1,
            pad: 0,
            __pad2: 0,
            totalhigh: 0,
            freehigh: 0,
            mem_unit: 1,
            _f: [0; 4],
        };
        uaccess::write_user_val(info, si)?;
        Ok(0)
    }

    fn sys_rt_sigpending(&mut self, set: usize, sigsetsize: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if sigsetsize != 8 {
            return Err(Errno::EINVAL);
        }
        if set == 0 {
            return Err(Errno::EFAULT);
        }
        uaccess::write_user_val(set, self.posix.sig_pending & self.posix.sig_mask)?;
        Ok(0)
    }

    fn sys_rt_sigsuspend(&mut self, mask: usize, sigsetsize: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if sigsetsize != 8 {
            return Err(Errno::EINVAL);
        }
        let _new_mask: u64 = uaccess::read_user_val(mask)?;
        Err(Errno::EINTR)
    }

    fn sys_rt_sigtimedwait(
        &mut self,
        set: usize,
        _info: usize,
        _timeout: usize,
        sigsetsize: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if sigsetsize != 8 {
            return Err(Errno::EINVAL);
        }
        let _wait_set: u64 = uaccess::read_user_val(set)?;
        Err(Errno::EAGAIN)
    }

    fn sys_tkill(&mut self, tid: i32, sig: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if !(0..=64).contains(&sig) {
            return Err(Errno::EINVAL);
        }
        if tid != 0 && tid as u64 != self.tid {
            return Err(Errno::ESRCH);
        }
        if sig > 0 {
            self.posix.sig_pending |= 1u64 << ((sig - 1) as u32);
        }
        Ok(0)
    }

    fn sys_mremap(
        &mut self,
        old_addr: usize,
        old_size: usize,
        new_size: usize,
        flags: u32,
        _new_addr: usize,
    ) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if (old_addr & (PAGE_SIZE - 1)) != 0 || new_size == 0 {
            return Err(Errno::EINVAL);
        }
        let old_aligned = align_up_u64(old_size as u64, PAGE_SIZE as u64);
        let new_aligned = align_up_u64(new_size as u64, PAGE_SIZE as u64);
        if new_aligned <= old_aligned {
            return Ok(old_addr);
        }
        if (flags & MREMAP_MAYMOVE) == 0 {
            return Err(Errno::ENOMEM);
        }
        let new_va = self.sys_mmap(
            0,
            new_size,
            MmapProt::READ | MmapProt::WRITE,
            MmapFlags::PRIVATE | MmapFlags::ANONYMOUS,
            -1,
            0,
        )?;
        let copy_len = old_size.min(new_size);
        if copy_len > 0 {
            let mut chunk = [0u8; 256];
            let mut off = 0usize;
            while off < copy_len {
                let take = (copy_len - off).min(chunk.len());
                uaccess::copy_from_user(old_addr + off, &mut chunk[..take])?;
                uaccess::copy_to_user(new_va + off, &chunk[..take])?;
                off += take;
            }
        }
        let _ = self.sys_munmap(old_addr, old_size);
        Ok(new_va)
    }

    fn sys_msync(&mut self, addr: usize, _length: usize, _flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        if (addr & (PAGE_SIZE - 1)) != 0 {
            return Err(Errno::EINVAL);
        }
        Ok(0)
    }

    fn sys_mlock(&mut self, _addr: usize, _len: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_munlock(&mut self, _addr: usize, _len: usize) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_mlockall(&mut self, _flags: i32) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
    }

    fn sys_munlockall(&mut self) -> Result<usize, Errno> {
        self.seccomp_guard()?;
        Ok(0)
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

impl KernelSyscallRuntime {
    fn write_sockaddr_un(&self, addr: usize, addrlen: usize, path: Option<&[u8]>) -> Result<(), Errno> {
        let cur_len: u32 = uaccess::read_user_val(addrlen)?;
        let mut raw = [0u8; 110];
        raw[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
        let total = if let Some(p) = path {
            let n = p.len().min(MAX_UNIX_PATH);
            raw[2..2 + n].copy_from_slice(&p[..n]);
            if !p.is_empty() && p[0] != 0 && n < MAX_UNIX_PATH {
                2 + n + 1
            } else {
                2 + n
            }
        } else {
            2
        };
        let copy_n = (cur_len as usize).min(total);
        uaccess::copy_to_user(addr, &raw[..copy_n])?;
        uaccess::write_user_val(addrlen, total as u32)?;
        Ok(())
    }

    fn write_sockaddr_inet(&self, addr: usize, addrlen: usize, ia: InetAddr) -> Result<(), Errno> {
        let cur_len: u32 = uaccess::read_user_val(addrlen)?;
        let mut raw = [0u8; 28];
        let total = ia.write_sockaddr(&mut raw);
        let copy_n = (cur_len as usize).min(total);
        uaccess::copy_to_user(addr, &raw[..copy_n])?;
        uaccess::write_user_val(addrlen, total as u32)?;
        Ok(())
    }

    fn socket_ioctl(&mut self, cmd: u32, arg: usize) -> Result<usize, Errno> {
        if cmd == SIOCGIFCONF {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            let mut ifc = [0u8; 16];
            uaccess::copy_from_user(arg, &mut ifc)?;
            let buf_len = i32::from_ne_bytes([ifc[0], ifc[1], ifc[2], ifc[3]]);
            let buf_ptr = u64::from_ne_bytes([ifc[8], ifc[9], ifc[10], ifc[11], ifc[12], ifc[13], ifc[14], ifc[15]]) as usize;
            if buf_ptr == 0 || buf_len < 40 {
                ifc[0..4].copy_from_slice(&40i32.to_ne_bytes());
                uaccess::copy_to_user(arg, &ifc)?;
                return Ok(0);
            }
            let mut ifreq = [0u8; 40];
            loopback::fill_ifreq_lo_addr(&mut ifreq).map_err(net_to_errno)?;
            uaccess::copy_to_user(buf_ptr, &ifreq)?;
            ifc[0..4].copy_from_slice(&40i32.to_ne_bytes());
            uaccess::copy_to_user(arg, &ifc)?;
            return Ok(0);
        }
        if arg == 0 {
            return Err(Errno::EFAULT);
        }
        let mut ifreq = [0u8; 40];
        uaccess::copy_from_user(arg, &mut ifreq)?;
        loopback::handle_ifreq_ioctl(cmd, &mut ifreq).map_err(net_to_errno)?;
        uaccess::copy_to_user(arg, &ifreq)?;
        Ok(0)
    }

    fn stat_fd_kernel(&mut self, fd: i32) -> Result<AbiStat, Errno> {
        if fd < 0 {
            return Err(Errno::EBADF);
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
                if let Some(vst) = self.vfs.as_ref().and_then(|v| v.stat("/dev/console").ok()) {
                    st.st_ino = vst.ino;
                    st.st_mode = 0o020_000 | (vst.mode & 0o7777);
                    st.st_rdev = vst.rdev;
                } else {
                    st.st_ino = (fd + 1) as u64;
                    st.st_mode = 0o020_666;
                    st.st_rdev = 0x0501;
                }
            }
            FdKind::Epoll { .. } => {
                st.st_ino = 1000 + fd as u64;
                st.st_mode = 0o010_600;
            }
            FdKind::PipeRead { id } | FdKind::PipeWrite { id } => {
                st.st_ino = 2000 + *id as u64;
                st.st_mode = 0o010_600;
            }
            FdKind::Memfd { id, .. } => {
                st.st_ino = 3000 + *id as u64;
                st.st_mode = 0o100_600;
                st.st_size = self.memfds.size(*id)? as i64;
            }
            FdKind::UnixSock { id } => {
                st.st_ino = 4000 + *id as u64;
                st.st_mode = 0o140_777;
            }
            FdKind::NetlinkSock { id } => {
                st.st_ino = 4100 + *id as u64;
                st.st_mode = 0o140_777;
            }
            FdKind::InetSock { id } => {
                st.st_ino = 4200 + *id as u64;
                st.st_mode = 0o140_777;
            }
            FdKind::EventFd { id } => {
                st.st_ino = 4300 + *id as u64;
                st.st_mode = 0o010_600;
            }
            FdKind::Binder { domain, .. } => {
                st.st_ino = 5000 + Self::binder_index(*domain) as u64;
                st.st_mode = 0o020_666;
            }
            FdKind::Ashmem { id, .. } => {
                st.st_ino = 6000 + *id as u64;
                st.st_mode = 0o020_666;
                st.st_size = self.ashmem.get(*id).ok_or(Errno::EBADF)?.region.size() as i64;
            }
            FdKind::SelinuxNode { name, .. } => {
                st.st_ino = 7000 + fd as u64;
                st.st_mode = 0o100_644;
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
                st.st_mode = 0o100_644;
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
                st.st_nlink = vst.nlink.max(1);
                st.st_uid = vst.uid;
                st.st_gid = vst.gid;
                st.st_rdev = vst.rdev;
                st.st_size = vst.size as i64;
                st.st_blocks = vst.size.div_ceil(512) as i64;
                st.st_atime = vst.atime_sec as i64;
                st.st_atime_nsec = vst.atime_nsec as i64;
                st.st_mtime = vst.mtime_sec as i64;
                st.st_mtime_nsec = vst.mtime_nsec as i64;
                st.st_ctime = vst.ctime_sec as i64;
                st.st_ctime_nsec = vst.ctime_nsec as i64;
            }
        }
        Ok(st)
    }

    fn stat_path_kernel(&mut self, dirfd: i32, pathname: usize, flags: i32) -> Result<AbiStat, Errno> {
        let path = self.resolve_at(dirfd, pathname)?;
        let mut st = AbiStat {
            st_nlink: 1,
            st_blksize: 4096,
            ..AbiStat::default()
        };
        if let Some(domain) = Self::parse_binder_domain(&path) {
            st.st_ino = 5000 + Self::binder_index(domain) as u64;
            st.st_mode = 0o020_666;
            return Ok(st);
        }
        if path == "/dev/ashmem" {
            st.st_ino = 6000;
            st.st_mode = 0o020_666;
            return Ok(st);
        }
        if let Some(node) = path.strip_prefix(SELINUX_FS_PREFIX) {
            let size = self.selinux_node_size(node).ok_or(Errno::ENOENT)?;
            st.st_ino = 7000;
            st.st_mode = 0o100_644;
            st.st_size = size as i64;
            return Ok(st);
        }
        if let Some(ref vfs) = self.vfs {
            let vst_res = if (flags & AT_SYMLINK_NOFOLLOW) != 0 {
                vfs.lstat(&path)
            } else {
                vfs.stat(&path)
            };
            if let Ok(vst) = vst_res {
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
                st.st_nlink = vst.nlink.max(1);
                st.st_uid = vst.uid;
                st.st_gid = vst.gid;
                st.st_rdev = vst.rdev;
                st.st_size = vst.size as i64;
                st.st_blocks = vst.size.div_ceil(512) as i64;
                st.st_atime = vst.atime_sec as i64;
                st.st_atime_nsec = vst.atime_nsec as i64;
                st.st_mtime = vst.mtime_sec as i64;
                st.st_mtime_nsec = vst.mtime_nsec as i64;
                st.st_ctime = vst.ctime_sec as i64;
                st.st_ctime_nsec = vst.ctime_nsec as i64;
                return Ok(st);
            }
        }
        if let Some(ref mut backend) = self.ro_fs {
            if let Some(size) = backend.stat_size(&path) {
                st.st_ino = 8000;
                st.st_mode = 0o100_644;
                st.st_size = size as i64;
                st.st_blocks = size.div_ceil(512) as i64;
                return Ok(st);
            }
        }
        Err(Errno::ENOENT)
    }

    fn ensure_path_exists(&mut self, path: &str) -> Result<(), Errno> {
        if Self::parse_binder_domain(path).is_some() || path == "/dev/ashmem" {
            return Ok(());
        }
        if let Some(node) = path.strip_prefix(SELINUX_FS_PREFIX) {
            return if is_known_selinux_node(node) {
                Ok(())
            } else {
                Err(Errno::ENOENT)
            };
        }
        if let Some(ref vfs) = self.vfs {
            if vfs.stat(path).is_ok() {
                return Ok(());
            }
        }
        if let Some(ref mut backend) = self.ro_fs {
            if backend.stat_size(path).is_some() {
                return Ok(());
            }
        }
        Err(Errno::ENOENT)
    }

    fn stdin_has_byte(&mut self) -> bool {
        if self.posix.stdin_peek.is_some() {
            return true;
        }
        if let Some(b) = console::read_byte() {
            self.posix.stdin_peek = Some(b);
            return true;
        }
        false
    }

    fn stdin_next_byte(&mut self) -> Option<u8> {
        self.posix.stdin_peek.take().or_else(console::read_byte)
    }

    fn fd_is_tty_in(&self, fd: i32) -> bool {
        match self.fds.get(fd as usize).and_then(Option::as_ref).map(|e| &e.kind) {
            Some(FdKind::Stdin) => true,
            Some(FdKind::VfsFile { path, .. }) => path == "/dev/tty" || path == "/dev/console",
            _ => false,
        }
    }

    fn fd_poll_events(&mut self, fd: i32, requested: i16) -> i16 {
        let Some(kind) = self.fds.get(fd as usize).and_then(Option::as_ref).map(|e| e.kind.clone()) else {
            return POLLNVAL;
        };
        let mut rev: i16 = 0;
        match &kind {
            FdKind::Stdin => {
                if (requested & POLLIN) != 0 && (!self.serial_shell || self.stdin_has_byte()) {
                    rev |= POLLIN;
                }
            }
            FdKind::VfsFile { path, .. } if path == "/dev/tty" || path == "/dev/console" => {
                if (requested & POLLIN) != 0 && (!self.serial_shell || self.stdin_has_byte()) {
                    rev |= POLLIN;
                }
                if (requested & POLLOUT) != 0 {
                    rev |= POLLOUT;
                }
            }
            FdKind::Stdout | FdKind::Stderr => {
                if (requested & POLLOUT) != 0 {
                    rev |= POLLOUT;
                }
            }
            FdKind::PipeRead { id } => {
                if (requested & POLLIN) != 0 && self.pipes.readable(*id) {
                    rev |= POLLIN;
                }
                if self.pipes.has_eof(*id) {
                    rev |= POLLHUP;
                }
            }
            FdKind::PipeWrite { id } => {
                if (requested & POLLOUT) != 0 && self.pipes.writable(*id) {
                    rev |= POLLOUT;
                }
                if self.pipes.is_broken(*id) {
                    rev |= POLLERR;
                }
            }
            FdKind::EventFd { id } => {
                if let Some(Some(ev)) = self.posix.eventfds.get(*id) {
                    if (requested & POLLIN) != 0 && ev.counter > 0 {
                        rev |= POLLIN;
                    }
                    if (requested & POLLOUT) != 0 && ev.counter < u64::MAX - 1 {
                        rev |= POLLOUT;
                    }
                }
            }
            FdKind::UnixSock { id } => {
                if let Ok((r, w, hup)) = self.unix_socks.poll_ready(*id) {
                    if r && (requested & POLLIN) != 0 {
                        rev |= POLLIN;
                    }
                    if w && (requested & POLLOUT) != 0 {
                        rev |= POLLOUT;
                    }
                    if hup {
                        rev |= POLLHUP;
                    }
                }
            }
            FdKind::NetlinkSock { id } => {
                if let Ok((r, w, hup)) = self.netlink_socks.poll_ready(*id) {
                    if r && (requested & POLLIN) != 0 {
                        rev |= POLLIN;
                    }
                    if w && (requested & POLLOUT) != 0 {
                        rev |= POLLOUT;
                    }
                    if hup {
                        rev |= POLLHUP;
                    }
                }
            }
            FdKind::InetSock { id } => {
                if let Ok((r, w, hup)) = self.inet_socks.poll_ready(*id) {
                    if r && (requested & POLLIN) != 0 {
                        rev |= POLLIN;
                    }
                    if w && (requested & POLLOUT) != 0 {
                        rev |= POLLOUT;
                    }
                    if hup {
                        rev |= POLLHUP;
                    }
                }
            }
            FdKind::VfsFile { .. }
            | FdKind::Memfd { .. }
            | FdKind::Ext4File { .. }
            | FdKind::Ashmem { .. }
            | FdKind::SelinuxNode { .. } => {
                rev |= requested & (POLLIN | POLLOUT);
            }
            FdKind::Epoll { .. } | FdKind::Binder { .. } => {}
        }
        rev
    }

    fn fd_bytes_available(&mut self, fd: i32) -> Option<usize> {
        let entry = self.fds.get(fd as usize).and_then(Option::as_ref)?;
        match &entry.kind {
            FdKind::Memfd { id, offset } => {
                let sz = self.memfds.size(*id).ok()?;
                Some(sz.saturating_sub(*offset))
            }
            FdKind::VfsFile { path, offset } => {
                let sz = self.vfs.as_ref()?.stat(path).ok()?.size;
                Some(sz.saturating_sub(*offset) as usize)
            }
            FdKind::Ext4File { path, offset } => {
                let p = path.clone();
                let off = *offset;
                let sz = self.ro_fs.as_mut()?.stat_size(&p)?;
                Some(sz.saturating_sub(off) as usize)
            }
            FdKind::PipeRead { id } => Some(self.pipes.bytes_available(*id)),
            FdKind::UnixSock { id } => self.unix_socks.bytes_available(*id).ok(),
            FdKind::NetlinkSock { id } => self.netlink_socks.bytes_available(*id).ok(),
            FdKind::InetSock { id } => self.inet_socks.bytes_available(*id).ok(),
            FdKind::EventFd { id } => {
                let _ = self.posix.eventfds.get(*id).and_then(Option::as_ref)?;
                Some(size_of::<u64>())
            }
            _ => None,
        }
    }

    fn tty_ioctl(&mut self, fd: i32, cmd: u32, arg: usize) -> Result<usize, Errno> {
        match cmd {
            TCGETS => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                uaccess::write_user_val(arg, self.posix.termios)?;
                Ok(0)
            }
            TCSETS | TCSETSW | TCSETSF => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                self.posix.termios = uaccess::read_user_val(arg)?;
                Ok(0)
            }
            TCGETS2 => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                uaccess::write_user_val(
                    arg,
                    KernelTermios2 {
                        base: self.posix.termios,
                        c_ispeed: 115_200,
                        c_ospeed: 115_200,
                    },
                )?;
                Ok(0)
            }
            TCSETS2 => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let t2: KernelTermios2 = uaccess::read_user_val(arg)?;
                self.posix.termios = t2.base;
                Ok(0)
            }
            TIOCGWINSZ => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                uaccess::write_user_val(arg, self.posix.winsize)?;
                Ok(0)
            }
            TIOCSWINSZ => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                self.posix.winsize = uaccess::read_user_val(arg)?;
                Ok(0)
            }
            TIOCGPGRP => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                uaccess::write_user_val(arg, self.posix.tty_pgid as i32)?;
                Ok(0)
            }
            TIOCSPGRP => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let pgid: i32 = uaccess::read_user_val(arg)?;
                if pgid < 0 {
                    return Err(Errno::EINVAL);
                }
                self.posix.tty_pgid = pgid as u64;
                Ok(0)
            }
            TIOCGSID => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                uaccess::write_user_val(arg, self.posix.sid as i32)?;
                Ok(0)
            }
            TIOCSCTTY | TIOCNOTTY | TCFLSH | TCSBRK | TCXONC => Ok(0),
            FIOCLEX => {
                if let Some(Some(entry)) = self.fds.get_mut(fd as usize) {
                    entry.fd_flags |= FD_CLOEXEC;
                }
                Ok(0)
            }
            FIONCLEX => {
                if let Some(Some(entry)) = self.fds.get_mut(fd as usize) {
                    entry.fd_flags &= !FD_CLOEXEC;
                }
                Ok(0)
            }
            FIONBIO => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let on: i32 = uaccess::read_user_val(arg)?;
                if let Some(Some(entry)) = self.fds.get_mut(fd as usize) {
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
                let avail = i32::from(self.stdin_has_byte());
                uaccess::write_user_val(arg, avail)?;
                Ok(0)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn copy_between_fds(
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
                Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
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

    fn read_kernel_at(&mut self, fd: i32, off: u64, out: &mut [u8]) -> Result<usize, Errno> {
        let kind = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::VfsFile { path, .. } => {
                self.vfs.as_ref().ok_or(Errno::ENOSYS)?.read(&path, off, out).map_err(vfs_to_errno)
            }
            FdKind::Memfd { id, .. } => self.memfds.read(id, off as usize, out),
            FdKind::Ext4File { path, .. } => {
                self.ro_fs.as_mut().ok_or(Errno::ENOENT)?.read_at(&path, off, out)
            }
            FdKind::PipeRead { .. } | FdKind::PipeWrite { .. } | FdKind::UnixSock { .. } => {
                Err(Errno::ESPIPE)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn read_kernel_seq(&mut self, fd: i32, out: &mut [u8]) -> Result<usize, Errno> {
        let kind = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::PipeRead { id } => self.pipes.read(id, out),
            FdKind::UnixSock { id } => self.unix_socks.recv(id, out),
            FdKind::VfsFile { path, offset } => {
                let n = self.vfs.as_ref().ok_or(Errno::ENOSYS)?.read(&path, offset, out).map_err(vfs_to_errno)?;
                if let Some(Some(FdEntry { kind: FdKind::VfsFile { offset: o, .. }, .. })) = self.fds.get_mut(fd as usize) {
                    *o = o.saturating_add(n as u64);
                }
                Ok(n)
            }
            FdKind::Memfd { id, offset } => {
                let n = self.memfds.read(id, offset, out)?;
                if let Some(Some(FdEntry { kind: FdKind::Memfd { offset: o, .. }, .. })) = self.fds.get_mut(fd as usize) {
                    *o = o.saturating_add(n);
                }
                Ok(n)
            }
            FdKind::Ext4File { path, offset } => {
                let n = self.ro_fs.as_mut().ok_or(Errno::ENOENT)?.read_at(&path, offset, out)?;
                if let Some(Some(FdEntry { kind: FdKind::Ext4File { offset: o, .. }, .. })) = self.fds.get_mut(fd as usize) {
                    *o = o.saturating_add(n as u64);
                }
                Ok(n)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn write_kernel_at(&mut self, fd: i32, off: u64, data: &[u8]) -> Result<usize, Errno> {
        let kind = match self.fds.get(fd as usize).and_then(Option::as_ref) {
            Some(entry) => entry.kind.clone(),
            None => return Err(Errno::EBADF),
        };
        match kind {
            FdKind::VfsFile { path, .. } => {
                self.vfs.as_ref().ok_or(Errno::ENOSYS)?.write(&path, off, data).map_err(vfs_to_errno)
            }
            FdKind::Memfd { id, .. } => self.memfds.write(id, off as usize, data),
            FdKind::Ext4File { .. } => Err(Errno::EROFS),
            FdKind::PipeRead { .. } | FdKind::PipeWrite { .. } | FdKind::UnixSock { .. } => {
                Err(Errno::ESPIPE)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn write_kernel_seq(&mut self, fd: i32, data: &[u8]) -> Result<usize, Errno> {
        let kind = match self.fds.get(fd as usize).and_then(Option::as_ref) {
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
            FdKind::PipeWrite { id } => self.pipes.write(id, data),
            FdKind::UnixSock { id } => self.unix_socks.send(id, data),
            FdKind::VfsFile { path, offset } => {
                let n = self.vfs.as_ref().ok_or(Errno::ENOSYS)?.write(&path, offset, data).map_err(vfs_to_errno)?;
                if let Some(Some(FdEntry { kind: FdKind::VfsFile { offset: o, .. }, .. })) = self.fds.get_mut(fd as usize) {
                    *o = o.saturating_add(n as u64);
                }
                Ok(n)
            }
            FdKind::Memfd { id, offset } => {
                let n = self.memfds.write(id, offset, data)?;
                if let Some(Some(FdEntry { kind: FdKind::Memfd { offset: o, .. }, .. })) = self.fds.get_mut(fd as usize) {
                    *o = o.saturating_add(n);
                }
                Ok(n)
            }
            FdKind::Ext4File { .. } => Err(Errno::EROFS),
            _ => Err(Errno::EINVAL),
        }
    }
}
