use super::KernelSyscallRuntime;
use crate::mm::vmm::{VmKind, VmProt};
use rusnux_arch_aarch64::mmu::{PageFlags, PAGE_SIZE};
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
    let start = addr as u64;
    let va_limit = rt.mm.lock().vmm.va_limit;
    let end = start
        .checked_add(len as u64)
        .filter(|&end| end <= va_limit)
        .map(|end| super::align_up_u64(end, PAGE_SIZE as u64))
        .ok_or(Errno::ENOMEM)?;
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

    let mut cursor = start;
    {
        let mm = rt.mm.lock();
        while cursor < end {
            let area = mm.vmm.find(cursor).ok_or(Errno::ENOMEM)?;
            if area.kind == VmKind::Kernel && mprot.contains(MmapProt::WRITE) {
                return Err(Errno::EACCES);
            }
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
            cursor = area.end.min(end);
        }
    }

    cursor = start;
    while rt.mac_active() && cursor < end {
        let (next, kind, file, prot_cur) = {
            let mm = rt.mm.lock();
            let area = mm.vmm.find(cursor).ok_or(Errno::ENOMEM)?;
            (area.end.min(end), area.kind, area.security, area.prot)
        };
        cursor = next;
        let shared = prot_cur.contains(VmProt::SHARED);
        let write = mprot.contains(MmapProt::WRITE);
        let execute = mprot.contains(MmapProt::EXEC) && !prot_cur.contains(VmProt::EXEC);
        // Only a newly added permission is checked.
        if !execute && !(shared && write && !prot_cur.contains(VmProt::WRITE)) {
            continue;
        }
        match kind {
            VmKind::Heap if execute => rt.mac_self("execheap")?,
            VmKind::Stack if execute => rt.mac_self("execstack")?,
            VmKind::FileBacked | VmKind::Anonymous | VmKind::Reserved => {
                rt.mac_map(file, shared, write, execute)?;
            }
            _ => (),
        }
    }

    let flags = PageFlags {
        user: req_rwx != 0,
        writable: mprot.contains(MmapProt::WRITE),
        executable: mprot.contains(MmapProt::EXEC),
        ..PageFlags::user_rw()
    };
    cursor = start;
    while cursor < end {
        let (next, is_reserved) = {
            let mm = rt.mm.lock();
            let area = mm.vmm.find(cursor).ok_or(Errno::ENOMEM)?;
            (area.end.min(end), area.kind == VmKind::Reserved)
        };
        if is_reserved {
            if req_rwx != 0 {
                rt.map_new_user_pages(cursor, next, flags)?;
            }
        } else {
            for page in (cursor..next).step_by(PAGE_SIZE) {
                super::mmap::protect_user_page_hw(page as usize, flags)
                    .map_err(|()| Errno::ENOMEM)?;
            }
        }
        cursor = next;
    }
    rt.mm.lock().vmm.set_protection(start, end, vm_prot);
    Ok(0)
}
