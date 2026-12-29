use super::KernelSyscallRuntime;
use crate::mm::vmm::{VmKind, VmProt};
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
    let aligned_len = (len + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let mprot = MmapProt(prot);
    let req_rwx = prot & (MmapProt::READ | MmapProt::WRITE | MmapProt::EXEC);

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

    if let Some(area) = rt.vmm.find(addr as u64) {
        if area.kind == VmKind::Binder
            && (mprot.contains(MmapProt::WRITE) || mprot.contains(MmapProt::EXEC))
        {
            return Err(Errno::EACCES);
        }
        if area.ashmem_id.is_some() {
            // ACK rule: mprotect must never widen permissions past the ashmem
            // region's `prot_mask` or the `MAY_*` ceiling captured at `mmap`.
            if (req_rwx & !area.prot_mask) != 0 {
                return Err(Errno::EACCES);
            }
            if mprot.contains(MmapProt::READ) && !area.prot.contains(VmProt::MAY_READ) {
                return Err(Errno::EACCES);
            }
            if mprot.contains(MmapProt::WRITE) && !area.prot.contains(VmProt::MAY_WRITE) {
                return Err(Errno::EACCES);
            }
            if mprot.contains(MmapProt::EXEC) && !area.prot.contains(VmProt::MAY_EXEC) {
                return Err(Errno::EACCES);
            }
        }
        // Preserve `SHARED` and `MAY_*` ceiling flags across `mprotect`.
        let preserved = VmProt(
            area.prot.0
                & (VmProt::SHARED.0 | VmProt::MAY_READ.0 | VmProt::MAY_WRITE.0 | VmProt::MAY_EXEC.0),
        );
        vm_prot = vm_prot.union(preserved);
    }

    let _ = rt.vmm.protect(addr as u64, vm_prot);

    let writable = mprot.contains(MmapProt::WRITE);
    let executable = mprot.contains(MmapProt::EXEC);
    let mut off = 0usize;
    while off < aligned_len {
        let _ = super::mmap::protect_user_page_hw(addr + off, writable, executable);
        off += PAGE_SIZE;
    }
    Ok(0)
}
