//! `mprotect(2)` syscall implementation.

use crate::mmap::{map_new_user_pages, protect_user_page_hw, MmapHost};
use crate::vmm::{VmArea, VmKind, VmProt};
use crate::{align_up, PAGE_SIZE};
use rusnux_arch_aarch64::mmu::PageFlags;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::MmapProt;

/// Extra kernel operations required by [`sys_mprotect`].
pub trait MprotectHost: MmapHost {
    /// Returns a clone of the VMA covering `va`, if any.
    fn vma_at(&self, va: u64) -> Option<VmArea>;
    /// Returns `true` when MAC policy enforcement is active.
    fn mac_active(&self) -> bool;
    /// Checks a `process` permission of the calling domain on itself.
    fn mac_self(&mut self, perm: &str) -> Result<(), Errno>;
    /// Updates protection bits for VMAs covering `[start, end)`.
    fn set_vma_protection(&mut self, start: u64, end: u64, prot: VmProt);
}

/// Implements `mprotect(2)`.
pub fn sys_mprotect<C: MprotectHost>(
    cx: &mut C,
    addr: usize,
    len: usize,
    prot: u32,
) -> Result<usize, Errno> {
    let page_size = PAGE_SIZE as usize;
    if (addr & (page_size - 1)) != 0 || len == 0 {
        return Err(Errno::EINVAL);
    }
    let start = addr as u64;
    let va_limit = cx.va_limit();
    let end = start
        .checked_add(len as u64)
        .filter(|&end| end <= va_limit)
        .map(|end| align_up(end, PAGE_SIZE))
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
    while cursor < end {
        let area = cx.vma_at(cursor).ok_or(Errno::ENOMEM)?;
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

    cursor = start;
    while cx.mac_active() && cursor < end {
        let area = cx.vma_at(cursor).ok_or(Errno::ENOMEM)?;
        let (next, kind, file, prot_cur) = (area.end.min(end), area.kind, area.security, area.prot);
        cursor = next;
        let shared = prot_cur.contains(VmProt::SHARED);
        let write = mprot.contains(MmapProt::WRITE);
        let execute = mprot.contains(MmapProt::EXEC) && !prot_cur.contains(VmProt::EXEC);
        // Only a newly added permission is checked.
        if !execute && !(shared && write && !prot_cur.contains(VmProt::WRITE)) {
            continue;
        }
        match kind {
            VmKind::Heap if execute => cx.mac_self("execheap")?,
            VmKind::Stack if execute => cx.mac_self("execstack")?,
            VmKind::FileBacked | VmKind::Anonymous | VmKind::Reserved => {
                cx.mac_map(file, shared, write, execute)?;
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
        let area = cx.vma_at(cursor).ok_or(Errno::ENOMEM)?;
        let (next, is_reserved) = (area.end.min(end), area.kind == VmKind::Reserved);
        if is_reserved {
            if req_rwx != 0 {
                map_new_user_pages(cx, cursor, next, flags)?;
            }
        } else {
            for page in (cursor..next).step_by(page_size) {
                protect_user_page_hw(page as usize, flags).map_err(|()| Errno::ENOMEM)?;
            }
        }
        cursor = next;
    }
    cx.set_vma_protection(start, end, vm_prot);
    Ok(0)
}
