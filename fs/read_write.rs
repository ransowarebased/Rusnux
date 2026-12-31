//! `read(2)`, `write(2)` and their relatives (Linux `fs/read_write.c`).

use crate::internal::Current;
use core::mem::size_of;
use rusnux_arch::abi::fcntl::O_APPEND;
use rusnux_linux::uaccess;
use rusnux_linux::uio::Bounce;
use rusnux_security::selinux::hooks::MacHooks;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::IoVec;

/// `write(2)`.
pub fn sys_write<C: Current>(
    rt: &mut C,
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

/// `read(2)`.
pub fn sys_read<C: Current>(rt: &mut C, fd: i32, buf: usize, count: usize) -> Result<usize, Errno> {
    if buf == 0 && count > 0 {
        return Err(Errno::EFAULT);
    }
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    rt.mac_fd(fd, &["read"])?;
    rt.with_file(fd, |rt, file| file.f_op.read(file, rt, buf, count))
}

/// `lseek(2)`.
pub fn sys_lseek<C: Current>(
    rt: &mut C,
    fd: i32,
    offset: isize,
    whence: i32,
) -> Result<usize, Errno> {
    if fd < 0 {
        return Err(Errno::EBADF);
    }
    rt.with_file(fd, |rt, file| file.f_op.llseek(file, rt, offset, whence))
}

/// `writev(2)`.
pub fn sys_writev<C: Current>(
    rt: &mut C,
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
    let cnt = usize::try_from(iovcnt).map_err(|_| Errno::EINVAL)?;
    let mut total = 0usize;
    for i in 0..cnt {
        let entry_addr = iov
            .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        let vec: IoVec = uaccess::read_user_val(entry_addr)?;
        if vec.iov_len == 0 {
            continue;
        }
        let n = sys_write(rt, fd, vec.iov_base, vec.iov_len)?;
        total = total.saturating_add(n);
        if n < vec.iov_len {
            break;
        }
    }
    Ok(total)
}

/// `pread64(2)`.
pub fn sys_pread64<C: Current>(
    rt: &mut C,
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
        let off_u64 = u64::try_from(offset).map_err(|_| Errno::EINVAL)?;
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

/// `readv(2)`.
pub fn sys_readv<C: Current>(rt: &mut C, fd: i32, iov: usize, iovcnt: i32) -> Result<usize, Errno> {
    if !(0..=1024).contains(&iovcnt) {
        return Err(Errno::EINVAL);
    }
    if iovcnt == 0 {
        return Ok(0);
    }
    if iov == 0 {
        return Err(Errno::EFAULT);
    }
    let cnt = usize::try_from(iovcnt).map_err(|_| Errno::EINVAL)?;
    let mut total = 0usize;
    for i in 0..cnt {
        let entry_addr = iov
            .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        let vec: IoVec = uaccess::read_user_val(entry_addr)?;
        if vec.iov_len == 0 {
            continue;
        }
        let n = sys_read(rt, fd, vec.iov_base, vec.iov_len)?;
        total = total.saturating_add(n);
        if n < vec.iov_len {
            break;
        }
    }
    Ok(total)
}

/// `pwrite64(2)`.
pub fn sys_pwrite64<C: Current>(
    rt: &mut C,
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
        let off_u64 = u64::try_from(offset).map_err(|_| Errno::EINVAL)?;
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

/// `preadv(2)`.
pub fn sys_preadv<C: Current>(
    rt: &mut C,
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
        return sys_readv(rt, fd, iov, iovcnt);
    }
    if iovcnt == 0 {
        return Ok(0);
    }
    if iov == 0 {
        return Err(Errno::EFAULT);
    }
    let cnt = usize::try_from(iovcnt).map_err(|_| Errno::EINVAL)?;
    let mut cur = offset;
    let mut total = 0usize;
    for i in 0..cnt {
        let entry_addr = iov
            .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        let vec: IoVec = uaccess::read_user_val(entry_addr)?;
        if vec.iov_len == 0 {
            continue;
        }
        let n = sys_pread64(rt, fd, vec.iov_base, vec.iov_len, cur)?;
        total = total.saturating_add(n);
        cur = cur.saturating_add(isize::try_from(n).map_err(|_| Errno::EOVERFLOW)?);
        if n < vec.iov_len {
            break;
        }
    }
    Ok(total)
}

/// `pwritev(2)`.
pub fn sys_pwritev<C: Current>(
    rt: &mut C,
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
        return sys_writev(rt, fd, iov, iovcnt);
    }
    if iovcnt == 0 {
        return Ok(0);
    }
    if iov == 0 {
        return Err(Errno::EFAULT);
    }
    let cnt = usize::try_from(iovcnt).map_err(|_| Errno::EINVAL)?;
    let mut cur = offset;
    let mut total = 0usize;
    for i in 0..cnt {
        let entry_addr = iov
            .checked_add(i.checked_mul(size_of::<IoVec>()).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)?;
        let vec: IoVec = uaccess::read_user_val(entry_addr)?;
        if vec.iov_len == 0 {
            continue;
        }
        let n = sys_pwrite64(rt, fd, vec.iov_base, vec.iov_len, cur)?;
        total = total.saturating_add(n);
        cur = cur.saturating_add(isize::try_from(n).map_err(|_| Errno::EOVERFLOW)?);
        if n < vec.iov_len {
            break;
        }
    }
    Ok(total)
}

/// `sendfile(2)`.
pub fn sys_sendfile<C: Current>(
    rt: &mut C,
    out_fd: i32,
    in_fd: i32,
    offset: usize,
    count: usize,
) -> Result<usize, Errno> {
    copy_between_fds(rt, in_fd, offset, out_fd, 0, count)
}

/// `copy_file_range(2)`.
pub fn sys_copy_file_range<C: Current>(
    rt: &mut C,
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
    copy_between_fds(rt, fd_in, off_in, fd_out, off_out, len)
}

fn copy_between_fds<C: Current>(
    rt: &mut C,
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
            let off_u64 = u64::try_from(off).map_err(|_| Errno::EINVAL)?;
            let n = read_kernel_at(rt, in_fd, off_u64, &mut saved[..take]);
            buf = saved;
            n
        } else {
            read_kernel_seq(rt, in_fd, &mut buf[..take])
        };
        let n = match r_res {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                if total > 0 {
                    return Ok(total);
                }
                if e == Errno::EAGAIN {
                    return Err(
                        rt.with_file(in_fd, |rt, file| Ok(file.f_op.wait_readable(file, rt)))?
                    );
                }
                return Err(e);
            }
        };
        let w_res = if let Some(off) = out_off {
            let off_u64 = u64::try_from(off).map_err(|_| Errno::EINVAL)?;
            write_kernel_at(rt, out_fd, off_u64, &buf[..n])
        } else {
            write_kernel_seq(rt, out_fd, &buf[..n])
        };
        let written = match w_res {
            Ok(w) => w,
            Err(e) => return if total > 0 { Ok(total) } else { Err(e) },
        };
        let written_isize = isize::try_from(written).map_err(|_| Errno::EOVERFLOW)?;
        if let Some(ref mut off) = in_off {
            *off = off.saturating_add(written_isize);
        }
        if let Some(ref mut off) = out_off {
            *off = off.saturating_add(written_isize);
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

fn read_kernel_at<C: Current>(
    rt: &mut C,
    fd: i32,
    off: u64,
    out: &mut [u8],
) -> Result<usize, Errno> {
    rt.mac_fd(fd, &["read"])?;
    rt.with_file(fd, |rt, file| file.f_op.pread(file, rt, off, out))
}

fn read_kernel_seq<C: Current>(rt: &mut C, fd: i32, out: &mut [u8]) -> Result<usize, Errno> {
    rt.mac_fd(fd, &["read"])?;
    rt.with_file(fd, |rt, file| file.f_op.read_iter(file, rt, out))
}

fn write_kernel_at<C: Current>(rt: &mut C, fd: i32, off: u64, data: &[u8]) -> Result<usize, Errno> {
    rt.mac_fd(fd, &["write"])?;
    rt.with_file(fd, |rt, file| file.f_op.pwrite(file, rt, off, data))
}

fn write_kernel_seq<C: Current>(rt: &mut C, fd: i32, data: &[u8]) -> Result<usize, Errno> {
    rt.mac_fd(fd, &["write"])?;
    rt.with_file(fd, |rt, file| file.f_op.write_iter(file, rt, data))
}
