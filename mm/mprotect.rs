use super::KernelSyscallRuntime;
use crate::mm::vmm::VmProt;
use rusnux_arch_aarch64::mmu::PAGE_SIZE;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::MmapProt;

pub(super) fn sys_mprotect(
    rt: &mut KernelSyscallRuntime,
    addr: usize,
    len: usize,
    prot: u32,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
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
    let _ = rt.vmm.protect(addr as u64, vm_prot);
    Ok(0)
}
