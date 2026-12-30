//! `mremap(2)` syscall implementation.

use super::{align_up, PAGE_SIZE};
use crate::mmap::{sys_mmap, sys_munmap, MmapHost};
use rusnux_linux::uaccess;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::{MmapFlags, MmapProt};

/// `mremap` flags.
const MREMAP_MAYMOVE: u32 = 1;

/// Implements `mremap(2)`.
pub fn sys_mremap<C: MmapHost>(
    cx: &mut C,
    old_addr: usize,
    old_size: usize,
    new_size: usize,
    flags: u32,
    _new_addr: usize,
) -> Result<usize, Errno> {
    if (old_addr as u64 & (PAGE_SIZE - 1)) != 0 || new_size == 0 {
        return Err(Errno::EINVAL);
    }
    let old_aligned = align_up(old_size as u64, PAGE_SIZE);
    let new_aligned = align_up(new_size as u64, PAGE_SIZE);
    if new_aligned <= old_aligned {
        return Ok(old_addr);
    }
    if (flags & MREMAP_MAYMOVE) == 0 {
        return Err(Errno::ENOMEM);
    }
    let new_va = sys_mmap(
        cx,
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
    let _ = sys_munmap(cx, old_addr, old_size);
    Ok(new_va)
}
