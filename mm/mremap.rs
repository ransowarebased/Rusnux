//! `mremap(2)` syscall implementation.

use super::{align_up, PAGE_SIZE};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::{MmapFlags, MmapProt};

/// `mremap` flags.
const MREMAP_MAYMOVE: u32 = 1;

/// Kernel operations required by [`sys_mremap`].
pub trait MremapHost {
    /// Creates an anonymous private mapping (`mmap(2)`).
    fn mmap_anon(&mut self, len: usize, prot: u32, flags: u32) -> Result<usize, Errno>;
    /// Unmaps a previously mapped range (`munmap(2)`).
    fn munmap(&mut self, addr: usize, len: usize) -> Result<usize, Errno>;
    /// Copies bytes from user memory into `dst`.
    fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno>;
    /// Copies bytes from `src` into user memory.
    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno>;
}

/// Implements `mremap(2)`.
pub fn sys_mremap<H: MremapHost>(
    host: &mut H,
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
    let new_va = host.mmap_anon(
        new_size,
        MmapProt::READ | MmapProt::WRITE,
        MmapFlags::PRIVATE | MmapFlags::ANONYMOUS,
    )?;
    let copy_len = old_size.min(new_size);
    if copy_len > 0 {
        let mut chunk = [0u8; 256];
        let mut off = 0usize;
        while off < copy_len {
            let take = (copy_len - off).min(chunk.len());
            host.copy_from_user(old_addr + off, &mut chunk[..take])?;
            host.copy_to_user(new_va + off, &chunk[..take])?;
            off += take;
        }
    }
    let _ = host.munmap(old_addr, old_size);
    Ok(new_va)
}
