shared_operations! {
    use alloc::vec::Vec;
    use rusnux_linux::fs::{File, FileContext};
    use rusnux_uapi::errno::Errno;
    use rusnux_uapi::linux::fs::{SEEK_CUR, SEEK_END, SEEK_SET};
    /// Access to the current task's userspace during synchronous I/O.
    pub trait UserIo {
        fn validate_user_range(addr: usize, len: usize, write: bool) -> Result<(), Errno>;
        fn copy_from_user(src: usize, dst: &mut [u8]) -> Result<(), Errno>;
        fn copy_to_user(dst: usize, src: &[u8]) -> Result<(), Errno>;
    }
    /// `lseek(2)` of a seekable file; `end` is only asked for with `SEEK_END`.
    pub fn generic_file_llseek<C: FileContext>(
        file: &File<C>,
        offset: isize,
        whence: i32,
        end: impl FnOnce() -> Result<isize, Errno>,
    ) -> Result<usize, Errno> {
        let base = match whence {
            SEEK_SET => 0,
            SEEK_CUR => file.pos() as isize,
            SEEK_END => end()?,
            _ => return Err(Errno::EINVAL),
        };
        let next = base.checked_add(offset).ok_or(Errno::EINVAL)?;
        if next < 0 {
            return Err(Errno::EINVAL);
        }
        file.set_pos(next as u64);
        Ok(next as usize)
    }

    /// Kernel buffer for transfers to or from user memory.
    pub struct Bounce {
        stack: [u8; 256],
        heap: Vec<u8>,
    }

    impl Bounce {
        pub fn new(count: usize) -> Self {
            let stack = [0u8; 256];
            let heap = if count > stack.len() {
                alloc::vec![0u8; count.min(4096)]
            } else {
                Vec::new()
            };
            Self { stack, heap }
        }

        pub fn chunk(&mut self, left: usize) -> &mut [u8] {
            if self.heap.is_empty() {
                let take = left.min(self.stack.len());
                &mut self.stack[..take]
            } else {
                let take = left.min(self.heap.len());
                &mut self.heap[..take]
            }
        }
    }

    /// The copy loop of `write(2)`: `op` consumes one chunk at a time. A short
    /// chunk ends the call, and so does an error, which is only reported when
    /// nothing was written.
    pub fn write_from_user<U: UserIo>(
        buf: usize,
        count: usize,
        mut op: impl FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        if count == 0 {
            return Ok(0);
        }
        U::validate_user_range(buf, count, false)?;
        let mut bounce = Bounce::new(count);
        let mut total = 0usize;
        while total < count {
            let chunk = bounce.chunk(count - total);
            U::copy_from_user(buf + total, chunk)?;
            match op(chunk) {
                Ok(n) => {
                    total += n;
                    if n < chunk.len() {
                        break;
                    }
                }
                Err(e) => {
                    if total > 0 {
                        return Ok(total);
                    }
                    return Err(e);
                }
            }
        }
        Ok(total)
    }

    /// The copy loop of `read(2)`, like [`write_from_user`]. `one_shot` returns
    /// after the first chunk, for sources that would block on the next.
    pub fn read_to_user<U: UserIo>(
        buf: usize,
        count: usize,
        one_shot: bool,
        mut op: impl FnMut(&mut [u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        if count == 0 {
            return Ok(0);
        }
        U::validate_user_range(buf, count, true)?;
        let mut bounce = Bounce::new(count);
        let mut total = 0usize;
        while total < count {
            let chunk = bounce.chunk(count - total);
            match op(chunk) {
                Ok(n) => {
                    if n > 0 {
                        U::copy_to_user(buf + total, &chunk[..n])?;
                    }
                    total += n;
                    if n < chunk.len() || one_shot {
                        break;
                    }
                }
                Err(e) => {
                    if total > 0 {
                        return Ok(total);
                    }
                    return Err(e);
                }
            }
        }
        Ok(total)
    }
}

task_operations! {
    use super::{uaccess, KernelSyscallRuntime, O_APPEND};
    use core::mem::size_of;
    use rusnux_fs::read_write::Bounce;
    use rusnux_linux_compat::dispatch::SyscallHandler;
    use rusnux_linux_compat::errno::Errno;
    use rusnux_linux_compat::types::IoVec;

    pub(super) use rusnux_fs::read_write::generic_file_llseek;

    pub(super) fn sys_write(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        if buf == 0 && count > 0 {
            return Err(Errno::EFAULT);
        }
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        let append = rt.fdget(fd).is_ok_and(|e| e.file.flags() & O_APPEND != 0);
        rt.mac_fd(fd, &[if append { "append" } else { "write" }])?;
        rt.with_file(fd, |rt, file| file.f_op.write(file, rt, buf, count))
    }

    pub(super) fn sys_read(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        if buf == 0 && count > 0 {
            return Err(Errno::EFAULT);
        }
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        rt.mac_fd(fd, &["read"])?;
        rt.with_file(fd, |rt, file| file.f_op.read(file, rt, buf, count))
    }

    pub(super) fn sys_lseek(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        offset: isize,
        whence: i32,
    ) -> Result<usize, Errno> {
        if fd < 0 {
            return Err(Errno::EBADF);
        }
        rt.with_file(fd, |rt, file| file.f_op.llseek(file, rt, offset, whence))
    }

    pub(super) fn write_from_user(
        buf: usize,
        count: usize,
        op: impl FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        rusnux_fs::read_write::write_from_user::<KernelSyscallRuntime>(buf, count, op)
    }

    pub(super) fn read_to_user(
        buf: usize,
        count: usize,
        one_shot: bool,
        op: impl FnMut(&mut [u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno> {
        rusnux_fs::read_write::read_to_user::<KernelSyscallRuntime>(buf, count, one_shot, op)
    }

    impl rusnux_fs::read_write::UserIo for KernelSyscallRuntime {
        fn validate_user_range(addr: usize, len: usize, write: bool) -> Result<(), Errno> {
            uaccess::validate_user_range(addr, len, write)
        }
        fn copy_from_user(src: usize, dst: &mut [u8]) -> Result<(), Errno> {
            uaccess::copy_from_user(src, dst)
        }
        fn copy_to_user(dst: usize, src: &[u8]) -> Result<(), Errno> {
            uaccess::copy_to_user(dst, src)
        }
    }

    pub(super) fn sys_writev(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        iov: usize,
        iovcnt: i32,
    ) -> Result<usize, Errno> {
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
        rt.with_file(fd, |rt, file| {
            if count == 0 {
                return Ok(0);
            }
            uaccess::validate_user_range(buf, count, true)?;
            let off_u64 = offset as u64;
            let mut bounce = Bounce::new(count);
            let mut total = 0usize;
            while total < count {
                let chunk = bounce.chunk(count - total);
                let cur_off = off_u64.checked_add(total as u64).ok_or(Errno::EINVAL)?;
                let n = file.f_op.pread(file, rt, cur_off, chunk)?;
                if n > 0 {
                    uaccess::copy_to_user(buf + total, &chunk[..n])?;
                }
                total += n;
                if n < chunk.len() {
                    break;
                }
            }
            Ok(total)
        })
    }

    pub(super) fn sys_readv(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        iov: usize,
        iovcnt: i32,
    ) -> Result<usize, Errno> {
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
        rt.with_file(fd, |rt, file| {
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
                let n = file.f_op.pwrite(file, rt, cur_off, chunk)?;
                total += n;
                if n < take {
                    break;
                }
            }
            Ok(total)
        })
    }

    pub(super) fn sys_preadv(
        rt: &mut KernelSyscallRuntime,
        fd: i32,
        iov: usize,
        iovcnt: i32,
        offset: isize,
        _flags: i32,
    ) -> Result<usize, Errno> {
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
                            return Err(self
                                .with_file(in_fd, |rt, file| Ok(file.f_op.wait_readable(file, rt)))?);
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
            self.with_file(fd, |rt, file| file.f_op.pread(file, rt, off, out))
        }

        pub(super) fn read_kernel_seq(&mut self, fd: i32, out: &mut [u8]) -> Result<usize, Errno> {
            self.mac_fd(fd, &["read"])?;
            self.with_file(fd, |rt, file| file.f_op.read_iter(file, rt, out))
        }

        pub(super) fn write_kernel_at(
            &mut self,
            fd: i32,
            off: u64,
            data: &[u8],
        ) -> Result<usize, Errno> {
            self.mac_fd(fd, &["write"])?;
            self.with_file(fd, |rt, file| file.f_op.pwrite(file, rt, off, data))
        }

        pub(super) fn write_kernel_seq(&mut self, fd: i32, data: &[u8]) -> Result<usize, Errno> {
            self.mac_fd(fd, &["write"])?;
            self.with_file(fd, |rt, file| file.f_op.write_iter(file, rt, data))
        }
    }
}
