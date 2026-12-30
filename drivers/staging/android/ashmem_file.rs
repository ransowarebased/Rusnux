//! Open file operations and ioctls for Android `/dev/ashmem`.
use super::file_table::{alloc_file, File, FileRef};
use super::mmap::{copy_from_phys_page, copy_to_phys_page, finish_shared_map_hw, map_shared_page_hw, zero_phys_page};
use super::read_write::{generic_file_llseek, read_to_user, write_from_user};
use super::{
    align_up_u64, ashmem_to_errno, uaccess, KernelSyscallRuntime, MAX_ASHMEM_BACKING_SIZE,
};
use crate::fs::{FileOperations, MmapRequest};
use crate::mm::pmm::{pmm_alloc_frame_reclaim, pmm_free_frame};
use crate::mm::vmm::{VmArea, VmKind, VmProt};
use alloc::vec::Vec;
use rusnux_arch_aarch64::mmu::PAGE_SIZE;
use rusnux_drv_android::ashmem::{
    AshmemIoctlArg, AshmemPin, ASHMEM_GET_NAME, ASHMEM_GET_PIN_STATUS, ASHMEM_GET_PROT_MASK,
    ASHMEM_GET_SIZE, ASHMEM_NAME_LEN, ASHMEM_PIN, ASHMEM_PURGE_ALL_CACHES, ASHMEM_SET_NAME,
    ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE, ASHMEM_UNPIN,
};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{MmapProt, Stat};

/// An open `/dev/ashmem` region descriptor.
pub(crate) struct AshmemFile {
    pub(crate) id: usize,
}

impl KernelSyscallRuntime {
    /// `/dev/ashmem` gives every open its own region.
    pub(super) fn open_ashmem(&mut self, fd_flags: i32, status_flags: i32) -> Result<usize, Errno> {
        let id = crate::file::ASHMEM.lock().create().map_err(ashmem_to_errno)?;
        let file = alloc_file(AshmemFile { id }, None, status_flags);
        self.fd_install(file, fd_flags).map(|fd| fd as usize)
    }
}

impl FileOperations<KernelSyscallRuntime> for AshmemFile {
    fn read(
        &self,
        file: &File,
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        read_to_user(buf, count, false, |chunk| self.read_iter(file, rt, chunk))
    }

    fn write(
        &self,
        file: &File,
        rt: &mut KernelSyscallRuntime,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        write_from_user(buf, count, |chunk| self.write_iter(file, rt, chunk))
    }

    fn read_iter(
        &self,
        file: &File,
        _rt: &mut KernelSyscallRuntime,
        out: &mut [u8],
    ) -> Result<usize, Errno> {
        let off = file.pos() as usize;
        let ashmem = crate::file::ASHMEM.lock();
        let entry = ashmem.get(self.id).ok_or(Errno::EBADF)?;
        let n = entry
            .read_at(off, out, copy_from_phys_page)
            .map_err(ashmem_to_errno)?;
        file.advance(n);
        Ok(n)
    }

    fn write_iter(
        &self,
        file: &File,
        _rt: &mut KernelSyscallRuntime,
        data: &[u8],
    ) -> Result<usize, Errno> {
        let off = file.pos() as usize;
        let mut ashmem = crate::file::ASHMEM.lock();
        let entry = ashmem.get_mut(self.id).ok_or(Errno::EBADF)?;
        let region_size = entry.region.size();
        if region_size == 0 || off >= region_size {
            return Err(Errno::EINVAL);
        }
        let cap = region_size.min(MAX_ASHMEM_BACKING_SIZE);
        if off >= cap {
            return Err(Errno::ENOSPC);
        }
        let max_n = data.len().min(cap - off);
        let n = entry
            .write_at(
                off,
                &data[..max_n],
                pmm_alloc_frame_reclaim,
                zero_phys_page,
                copy_to_phys_page,
            )
            .map_err(ashmem_to_errno)?;
        file.advance(n);
        Ok(n)
    }

    fn llseek(
        &self,
        file: &File,
        _rt: &mut KernelSyscallRuntime,
        offset: isize,
        whence: i32,
    ) -> Result<usize, Errno> {
        generic_file_llseek(file, offset, whence, || {
            let size = crate::file::ASHMEM.lock().get(self.id).ok_or(Errno::EBADF)?.region.size();
            Ok(size as isize)
        })
    }

    fn unlocked_ioctl(
        &self,
        _file: &File,
        rt: &mut KernelSyscallRuntime,
        cmd: u32,
        arg: usize,
    ) -> Result<usize, Errno> {
        let id = self.id;
        match cmd {
            ASHMEM_PURGE_ALL_CACHES => {
                if rt.cred.euid != 0 {
                    return Err(Errno::EPERM);
                }
                Ok(crate::file::ASHMEM.lock().purge_all_with(pmm_free_frame))
            }
            ASHMEM_SET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let len = uaccess::copy_cstr_bytes_from_user(arg, &mut buf)?;
                crate::file::ASHMEM.lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Name(&buf[..len]))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let ret = crate::file::ASHMEM
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::NameOut(&mut buf))
                    .map_err(ashmem_to_errno)?;
                uaccess::copy_to_user(arg, &buf)?;
                Ok(ret as usize)
            }
            ASHMEM_SET_SIZE => {
                // Android passes size by value in `arg`, not as a pointer.
                crate::file::ASHMEM.lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Size(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_SIZE => crate::file::ASHMEM
                .lock()
                .ioctl(id, cmd, &mut AshmemIoctlArg::None)
                .map(|v| v as usize)
                .map_err(ashmem_to_errno),
            ASHMEM_SET_PROT_MASK => {
                // Android passes protection mask by value in `arg`, not as a pointer.
                crate::file::ASHMEM.lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::ProtMask(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_PROT_MASK => crate::file::ASHMEM
                .lock()
                .ioctl(id, cmd, &mut AshmemIoctlArg::None)
                .map(|v| v as usize)
                .map_err(ashmem_to_errno),
            ASHMEM_PIN | ASHMEM_UNPIN | ASHMEM_GET_PIN_STATUS => {
                let pin = if arg == 0 {
                    if cmd == ASHMEM_GET_PIN_STATUS {
                        AshmemPin { offset: 0, len: 0 }
                    } else {
                        return Err(Errno::EFAULT);
                    }
                } else {
                    uaccess::read_user_val::<AshmemPin>(arg)?
                };
                crate::file::ASHMEM.lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Pin(pin))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn mmap(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        request: &MmapRequest,
        vma: &mut VmArea,
    ) -> Result<(), Errno> {
        let num_pages = (request.len as usize) / PAGE_SIZE;
        let mut ashmem = crate::file::ASHMEM.lock();
        let entry = ashmem.get_mut(self.id).ok_or(Errno::EBADF)?;
        let region_size = entry.region.size();
        if region_size == 0 {
            return Err(Errno::EINVAL);
        }
        let page_aligned_size = align_up_u64(region_size as u64, PAGE_SIZE as u64);
        let file_end = (request.offset as u64)
            .checked_add(request.len)
            .ok_or(Errno::EINVAL)?;
        if file_end > page_aligned_size {
            return Err(Errno::EINVAL);
        }
        let prot_mask = entry.region.prot_mask() as u32;
        let req_rwx = request.prot & (MmapProt::READ | MmapProt::WRITE | MmapProt::EXEC);
        if (req_rwx & !prot_mask) != 0 {
            return Err(Errno::EACCES);
        }
        let start_page = request.offset / PAGE_SIZE;
        for p in 0..num_pages {
            let page_va = (request.va as usize) + p * PAGE_SIZE;
            let page_idx = start_page + p;
            let shared_pa = entry
                .ensure_page(page_idx, pmm_alloc_frame_reclaim, zero_phys_page)
                .map_err(ashmem_to_errno)? as usize;
            map_shared_page_hw(crate::mmap::map_page_cb(), page_va, shared_pa, request.flags)?;
        }
        entry.inc_map();
        finish_shared_map_hw(crate::mmap::map_page_cb(), request.flags.executable);

        if (prot_mask & MmapProt::READ) != 0 {
            vma.prot = vma.prot.union(VmProt::MAY_READ);
        }
        if (prot_mask & MmapProt::WRITE) != 0 {
            vma.prot = vma.prot.union(VmProt::MAY_WRITE);
        }
        if (prot_mask & MmapProt::EXEC) != 0 {
            vma.prot = vma.prot.union(VmProt::MAY_EXEC);
        }
        vma.kind = VmKind::SharedMem;
        vma.ashmem_id = Some(self.id);
        vma.prot_mask = prot_mask;
        let label = b"/dev/ashmem";
        vma.name.fill(0);
        vma.name[..label.len()].copy_from_slice(label);
        vma.name_len = label.len();
        Ok(())
    }

    fn getattr(
        &self,
        _file: &File,
        _rt: &mut KernelSyscallRuntime,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        stat.st_ino = 6000 + self.id as u64;
        stat.st_mode = 0o020_666; // S_IFCHR | 0666
        stat.st_rdev = crate::vfs::ASHMEM_CHAR_RDEV;
        stat.st_size = crate::file::ASHMEM.lock().get(self.id).ok_or(Errno::EBADF)?.region.size() as i64;
        Ok(())
    }

    fn security(
        &self,
        _file: &File,
        rt: &mut KernelSyscallRuntime,
    ) -> Result<Option<(u32, &'static str)>, Errno> {
        rt.path_security("/dev/ashmem", false)
    }

    fn release(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _put: &mut Vec<FileRef>) {
        let _ = crate::file::ASHMEM.lock().close_with(self.id, pmm_free_frame);
    }
}
