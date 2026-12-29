use super::{align_up_u64, uaccess, KernelSyscallRuntime};
use rusnux_arch_aarch64::mmu::PAGE_SIZE;
use rusnux_linux_compat::dispatch::SyscallHandler;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{MmapFlags, MmapProt};

// `mremap` flags.
const MREMAP_MAYMOVE: u32 = 1;

pub(super) fn sys_mremap(
    rt: &mut KernelSyscallRuntime,
    old_addr: usize,
    old_size: usize,
    new_size: usize,
    flags: u32,
    _new_addr: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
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
    let new_va = rt.sys_mmap(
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
    let _ = rt.sys_munmap(old_addr, old_size);
    Ok(new_va)
}
