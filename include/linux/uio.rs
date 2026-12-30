//! Chunked transfers between user memory and kernel code (`include/linux/uio.h`).

use crate::uaccess;
use alloc::vec::Vec;
use rusnux_uapi::errno::Errno;

/// Kernel buffer for transfers to or from user memory.
pub struct Bounce {
    stack: [u8; 256],
    heap: Vec<u8>,
}

impl Bounce {
    /// A buffer sized for a transfer of `count` bytes.
    pub fn new(count: usize) -> Self {
        let stack = [0u8; 256];
        let heap = if count > stack.len() {
            alloc::vec![0u8; count.min(4096)]
        } else {
            Vec::new()
        };
        Self { stack, heap }
    }

    /// The buffer for the next chunk when `left` bytes remain.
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
pub fn write_from_user(
    buf: usize,
    count: usize,
    mut op: impl FnMut(&[u8]) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    if count == 0 {
        return Ok(0);
    }
    uaccess::validate_user_range(buf, count, false)?;
    let mut bounce = Bounce::new(count);
    let mut total = 0usize;
    while total < count {
        let chunk = bounce.chunk(count - total);
        uaccess::copy_from_user(buf + total, chunk)?;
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
pub fn read_to_user(
    buf: usize,
    count: usize,
    one_shot: bool,
    mut op: impl FnMut(&mut [u8]) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    if count == 0 {
        return Ok(0);
    }
    uaccess::validate_user_range(buf, count, true)?;
    let mut bounce = Bounce::new(count);
    let mut total = 0usize;
    while total < count {
        let chunk = bounce.chunk(count - total);
        match op(chunk) {
            Ok(n) => {
                if n > 0 {
                    uaccess::copy_to_user(buf + total, &chunk[..n])?;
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
