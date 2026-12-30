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
