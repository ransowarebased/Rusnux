use super::KernelSyscallRuntime;
use rusnux_arch_aarch64::mmu::PAGE_SIZE;
use rusnux_linux_compat::errno::Errno;

pub(super) fn sys_msync(
    rt: &mut KernelSyscallRuntime,
    addr: usize,
    _length: usize,
    _flags: i32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    if (addr & (PAGE_SIZE - 1)) != 0 {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}
