//! Task-binding runtime adapters for [`rusnux_fs::read_write`].

use super::{uaccess, KernelSyscallRuntime, O_APPEND};
use core::mem::size_of;
use rusnux_fs::read_write::Bounce;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::IoVec;

pub(crate) use rusnux_fs::read_write::generic_file_llseek;

pub(crate) fn sys_write(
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

pub(crate) fn sys_read(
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

pub(crate) fn sys_lseek(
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

pub(crate) fn write_from_user(
    buf: usize,
    count: usize,
    op: impl FnMut(&[u8]) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    rusnux_fs::read_write::write_from_user::<KernelSyscallRuntime>(buf, count, op)
}

pub(crate) fn read_to_user(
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

pub(crate) fn sys_writev(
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

pub(crate) fn sys_pread64(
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

pub(crate) fn sys_readv(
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

pub(crate) fn sys_pwrite64(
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

pub(crate) fn sys_preadv(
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

pub(crate) fn sys_pwritev(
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

pub(crate) fn sys_sendfile(
    rt: &mut KernelSyscallRuntime,
    out_fd: i32,
    in_fd: i32,
    offset: usize,
    count: usize,
) -> Result<usize, Errno> {
    rt.copy_between_fds(in_fd, offset, out_fd, 0, count)
}

pub(crate) fn sys_copy_file_range(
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
    pub(crate) fn copy_between_fds(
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

    pub(crate) fn read_kernel_at(
        &mut self,
        fd: i32,
        off: u64,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        self.mac_fd(fd, &["read"])?;
        self.with_file(fd, |rt, file| file.f_op.pread(file, rt, off, out))
    }

    pub(crate) fn read_kernel_seq(&mut self, fd: i32, out: &mut [u8]) -> Result<usize, Errno> {
        self.mac_fd(fd, &["read"])?;
        self.with_file(fd, |rt, file| file.f_op.read_iter(file, rt, out))
    }

    pub(crate) fn write_kernel_at(
        &mut self,
        fd: i32,
        off: u64,
        data: &[u8],
    ) -> Result<usize, Errno> {
        self.mac_fd(fd, &["write"])?;
        self.with_file(fd, |rt, file| file.f_op.pwrite(file, rt, off, data))
    }

    pub(crate) fn write_kernel_seq(&mut self, fd: i32, data: &[u8]) -> Result<usize, Errno> {
        self.mac_fd(fd, &["write"])?;
        self.with_file(fd, |rt, file| file.f_op.write_iter(file, rt, data))
    }
}
