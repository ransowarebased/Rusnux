use super::*;

impl SyscallHandler for KernelSyscallRuntime {
    fn on_syscall_enter(&mut self, _event: rusnux_linux_compat::dispatch::SyscallTraceEvent) {
        self.syscall_count = self.syscall_count.saturating_add(1);
    }

    fn write_user_utsname(&mut self, user_ptr: usize, uts: &UtsName) -> Result<(), Errno> {
        uaccess::write_user_val(user_ptr, *uts)
    }

    fn sys_write(&mut self, fd: i32, buf: usize, count: usize) -> Result<usize, Errno> {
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
        if !matches!(
            kind,
            FdKind::Stdout
                | FdKind::Stderr
                | FdKind::VfsFile { .. }
                | FdKind::PipeWrite { .. }
                | FdKind::Memfd { .. }
                | FdKind::UnixSock { .. }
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
                FdKind::UnixSock { id } => self.unix_socks.send(*id, chunk),
                _ => Err(Errno::EINVAL),
            };
            match res {
                Ok(n) => {
                    total += n;
                    if n < chunk.len() {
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
        if !matches!(
            kind,
            FdKind::Stdin
                | FdKind::VfsFile { .. }
                | FdKind::PipeRead { .. }
                | FdKind::Memfd { .. }
                | FdKind::UnixSock { .. }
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
                            chunk[n] = b;
                            n += 1;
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
                FdKind::UnixSock { id } => self.unix_socks.recv(*id, chunk),
                _ => Err(Errno::EINVAL),
            };
            match res {
                Ok(n) => {
                    if n > 0 {
                        uaccess::copy_to_user(buf + total, &chunk[..n])?;
                    }
                    total += n;
                    if n < chunk.len() {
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
            FdKind::PipeRead { .. } | FdKind::PipeWrite { .. } | FdKind::UnixSock { .. } => {
                Err(Errno::ESPIPE)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn sys_memfd_create(&mut self, name: usize, flags: u32) -> Result<usize, Errno> {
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
        _arg3: usize,
        _arg4: usize,
        _arg5: usize,
    ) -> Result<usize, Errno> {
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

    fn sys_unhandled(&mut self, nr: usize, args: [usize; 6]) -> Result<usize, Errno> {
        if nr == SYS_FTRUNCATE_NR {
            return self.ftruncate_fd(args[0] as i32, args[1]);
        }
        Err(Errno::ENOSYS)
    }

    fn sys_openat(
        &mut self,
        dirfd: i32,
        pathname: usize,
        flags: i32,
        _mode: u32,
    ) -> Result<usize, Errno> {
        let _ = flags;
        let path = self.read_cstr(pathname, 256)?;
        if dirfd != AT_FDCWD && !path.starts_with('/') {
            return Err(Errno::EBADF);
        }
        let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
        let _stat = vfs.stat(&path).map_err(vfs_to_errno)?;
        let fd = self.alloc_fd(FdKind::VfsFile { path, offset: 0 })?;
        Ok(fd as usize)
    }

    fn sys_close(&mut self, fd: i32) -> Result<usize, Errno> {
        if fd < 0 || (fd as usize) >= self.fds.len() {
            return Err(Errno::EBADF);
        }
        let Some(entry) = self.fds[fd as usize].take() else {
            return Err(Errno::EBADF);
        };
        self.drop_fd_kind(entry.kind);
        Ok(0)
    }

    fn sys_fstat(&mut self, fd: i32, statbuf: usize) -> Result<usize, Errno> {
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
        let mut uts = UtsName::default();
        write_default_utsname(&mut uts);
        self.write_user_utsname(buf, &uts)?;
        Ok(0)
    }

    fn sys_getpid(&mut self) -> Result<usize, Errno> {
        Ok(self.pid as usize)
    }

    fn sys_getppid(&mut self) -> Result<usize, Errno> {
        Ok(self.ppid as usize)
    }

    fn sys_gettid(&mut self) -> Result<usize, Errno> {
        Ok(self.tid as usize)
    }

    fn sys_getuid(&mut self) -> Result<usize, Errno> {
        Ok(self.uid as usize)
    }

    fn sys_geteuid(&mut self) -> Result<usize, Errno> {
        Ok(self.euid as usize)
    }

    fn sys_getgid(&mut self) -> Result<usize, Errno> {
        Ok(self.gid as usize)
    }

    fn sys_getegid(&mut self) -> Result<usize, Errno> {
        Ok(self.egid as usize)
    }

    fn sys_set_tid_address(&mut self, tidptr: usize) -> Result<usize, Errno> {
        self.clear_child_tid = tidptr;
        Ok(self.tid as usize)
    }

    fn sys_set_robust_list(&mut self, head: usize, len: usize) -> Result<usize, Errno> {
        if len != 24 {
            return Err(Errno::EINVAL);
        }
        self.robust_list_head = head;
        self.robust_list_len = len;
        Ok(0)
    }

    fn sys_brk(&mut self, brk: usize) -> Result<usize, Errno> {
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
        _offset: usize,
    ) -> Result<usize, Errno> {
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

        let page_flags = PageFlags {
            writable: mprot.contains(MmapProt::WRITE),
            executable: mprot.contains(MmapProt::EXEC),
            user: true,
            global: false,
            attr: rusnux_arch_aarch64::mmu::MemAttr::NormalWb,
        };
        if mflags.is_anonymous() || fd < 0 {
            self.map_new_user_pages(va, va + aligned_len, page_flags)?;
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
        if (addr & (PAGE_SIZE - 1)) != 0 || len == 0 {
            return Err(Errno::EINVAL);
        }
        let _ = self.vmm.remove_area(addr as u64);
        Ok(0)
    }

    fn sys_mprotect(&mut self, addr: usize, len: usize, prot: u32) -> Result<usize, Errno> {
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
        let path = self.read_cstr(filename, 256)?;
        if let Some(hook) = self.execve_hook {
            let code = hook(&path)?;
            return Ok(code as usize);
        }
        Err(Errno::ENOENT)
    }

    fn sys_wait4(
        &mut self,
        _pid: i32,
        _wstatus: usize,
        _options: i32,
        _rusage: usize,
    ) -> Result<usize, Errno> {
        Err(Errno::ECHILD)
    }

    fn sys_ioctl(&mut self, fd: i32, cmd: u32, arg: usize) -> Result<usize, Errno> {
        let slot = self.fds.get(fd as usize).and_then(|s| s.as_ref());
        let Some(entry) = slot else {
            return Err(Errno::EBADF);
        };
        let magic = ioc_type(cmd);
        let nr = ioc_nr(cmd);
        if magic == BINDER_IOC_MAGIC && nr == BINDER_VERSION_NR {
            if arg == 0 {
                return Err(Errno::EFAULT);
            }
            uaccess::write_user_val(arg, BINDER_PROTOCOL_VERSION)?;
            return Ok(0);
        }
        if let FdKind::VfsFile { path, .. } = &entry.kind {
            let vfs = self.vfs.as_ref().ok_or(Errno::ENOTTY)?;
            return vfs
                .ioctl(path, cmd, arg)
                .map(|v| v as usize)
                .map_err(vfs_to_errno);
        }
        Err(Errno::ENOTTY)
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
