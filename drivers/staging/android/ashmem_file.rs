//! Open file operations and ioctls for Android `/dev/ashmem`.

use crate::{
    AshmemError, AshmemIoctlArg, AshmemPin, AshmemRuntimeTable, ASHMEM_GET_NAME,
    ASHMEM_GET_PIN_STATUS, ASHMEM_GET_PROT_MASK, ASHMEM_GET_SIZE, ASHMEM_NAME_LEN, ASHMEM_PIN,
    ASHMEM_PURGE_ALL_CACHES, ASHMEM_SET_NAME, ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE, ASHMEM_UNPIN,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_lib::global::Global;
use rusnux_linux::fs::{File, FileContext, FileOperations, MmapRequest};
use rusnux_mm::pmm::{pmm_alloc_frame_reclaim, pmm_free_frame};
use rusnux_mm::vmm::{VmArea, VmKind, VmProt};
use rusnux_mm::{align_up, PAGE_SIZE};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::{MmapProt, Stat};

/// Maps an [`AshmemError`] to its Linux `errno`.
pub fn ashmem_to_errno(err: AshmemError) -> Errno {
    match err {
        AshmemError::UnsupportedIoctl => Errno::ENOTTY,
        AshmemError::TableFull => Errno::EMFILE,
        AshmemError::RangeTableFull | AshmemError::NoMemory => Errno::ENOMEM,
        AshmemError::NotFound => Errno::EBADF,
        AshmemError::AlreadySized
        | AshmemError::NotSized
        | AshmemError::InvalidRange
        | AshmemError::InvalidProtMask
        | AshmemError::InvalidArg
        | AshmemError::NameTooLong
        | AshmemError::NoBacking => Errno::EINVAL,
    }
}

/// Kernel operations required by [`AshmemFile`] and [`open_ashmem`].
pub trait AshmemFileHost: FileContext<VmArea = VmArea> {
    /// Global `/dev/ashmem` region table owned by the kernel.
    fn ashmem_table(&self) -> &'static Global<AshmemRuntimeTable>;
    /// Maximum backing bytes writable through `write(2)` per ashmem region.
    fn max_backing_size(&self) -> usize;
    /// Encoded character device number (`st_rdev`) for `/dev/ashmem`.
    fn ashmem_rdev(&self) -> u64;
    /// Calling process effective user ID.
    fn euid(&self) -> u32;
    /// Installs `file` into the calling process descriptor table.
    fn fd_install(&mut self, file: Arc<File<Self>>, fd_flags: i32) -> Result<i32, Errno>;
    /// Copies bytes produced by `fill` to userspace memory at `buf`.
    fn read_to_user(
        &mut self,
        buf: usize,
        count: usize,
        fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno>;
    /// Copies bytes from userspace memory at `buf` into `sink`.
    fn write_from_user(
        &mut self,
        buf: usize,
        count: usize,
        sink: impl FnMut(&mut Self, &[u8]) -> Result<usize, Errno>,
    ) -> Result<usize, Errno>;
    /// Generic `llseek(2)` helper using `size` for `SEEK_END`.
    fn generic_file_llseek(
        &mut self,
        file: &File<Self>,
        offset: isize,
        whence: i32,
        size: impl FnOnce(&mut Self) -> Result<isize, Errno>,
    ) -> Result<usize, Errno>;
    /// Copies a NUL-terminated C string from user memory into `dst`, returning its length.
    fn copy_cstr_from_user(&self, addr: usize, dst: &mut [u8]) -> Result<usize, Errno>;
    /// Copies bytes from `src` into user memory at `dst`.
    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno>;
    /// Reads a raw `AshmemPin` struct from user memory.
    fn read_pin_from_user(&self, addr: usize) -> Result<AshmemPin, Errno>;
    /// Zeroes a freshly allocated 4 KiB physical RAM frame.
    fn zero_phys_page(&self, pa: u64);
    /// Copies from a 4 KiB physical RAM frame at `off` into `dst`.
    fn copy_from_phys_page(&self, pa: u64, off: usize, dst: &mut [u8]);
    /// Copies `src` into a 4 KiB physical RAM frame at `off`.
    fn copy_to_phys_page(&self, pa: u64, off: usize, src: &[u8]);
    /// Maps one shared physical frame into user virtual memory.
    fn map_shared_page(
        &self,
        page_va: usize,
        pa: usize,
        flags: &Self::PageFlags,
    ) -> Result<(), Errno>;
    /// Completes a batch of shared page mappings (cache/TLB maintenance).
    fn finish_shared_map(&self, flags: &Self::PageFlags);
    /// Returns the SELinux `(sid, class)` for `path`, if MAC is active.
    fn path_security(
        &mut self,
        path: &str,
        follow: bool,
    ) -> Result<Option<(u32, &'static str)>, Errno>;
}

/// An open `/dev/ashmem` region descriptor.
pub struct AshmemFile {
    /// Index into the kernel's [`AshmemRuntimeTable`].
    pub id: usize,
}

/// `/dev/ashmem` gives every open its own region.
pub fn open_ashmem<C: AshmemFileHost>(
    cx: &mut C,
    fd_flags: i32,
    status_flags: i32,
) -> Result<usize, Errno> {
    let id = cx.ashmem_table().lock().create().map_err(ashmem_to_errno)?;
    let file = Arc::new(File::new(Box::new(AshmemFile { id }), None, status_flags));
    cx.fd_install(file, fd_flags).map(|fd| fd as usize)
}

impl<C: AshmemFileHost> FileOperations<C> for AshmemFile {
    fn read(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        cx.read_to_user(buf, count, |cx, chunk| self.read_iter(file, cx, chunk))
    }

    fn write(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        cx.write_from_user(buf, count, |cx, chunk| self.write_iter(file, cx, chunk))
    }

    fn read_iter(&self, file: &File<C>, cx: &mut C, out: &mut [u8]) -> Result<usize, Errno> {
        let off = file.pos() as usize;
        let ashmem = cx.ashmem_table().lock();
        let entry = ashmem.get(self.id).ok_or(Errno::EBADF)?;
        let n = entry
            .read_at(off, out, |pa, o, dst| cx.copy_from_phys_page(pa, o, dst))
            .map_err(ashmem_to_errno)?;
        file.advance(n);
        Ok(n)
    }

    fn write_iter(&self, file: &File<C>, cx: &mut C, data: &[u8]) -> Result<usize, Errno> {
        let off = file.pos() as usize;
        let cap_limit = cx.max_backing_size();
        let mut ashmem = cx.ashmem_table().lock();
        let entry = ashmem.get_mut(self.id).ok_or(Errno::EBADF)?;
        let region_size = entry.region.size();
        if region_size == 0 || off >= region_size {
            return Err(Errno::EINVAL);
        }
        let cap = region_size.min(cap_limit);
        if off >= cap {
            return Err(Errno::ENOSPC);
        }
        let max_n = data.len().min(cap - off);
        let n = entry
            .write_at(
                off,
                &data[..max_n],
                pmm_alloc_frame_reclaim,
                |pa| cx.zero_phys_page(pa),
                |pa, o, src| cx.copy_to_phys_page(pa, o, src),
            )
            .map_err(ashmem_to_errno)?;
        file.advance(n);
        Ok(n)
    }

    fn llseek(
        &self,
        file: &File<C>,
        cx: &mut C,
        offset: isize,
        whence: i32,
    ) -> Result<usize, Errno> {
        cx.generic_file_llseek(file, offset, whence, |cx| {
            let size = cx
                .ashmem_table()
                .lock()
                .get(self.id)
                .ok_or(Errno::EBADF)?
                .region
                .size();
            Ok(size as isize)
        })
    }

    fn unlocked_ioctl(
        &self,
        _file: &File<C>,
        cx: &mut C,
        cmd: u32,
        arg: usize,
    ) -> Result<usize, Errno> {
        let id = self.id;
        let table = cx.ashmem_table();
        match cmd {
            ASHMEM_PURGE_ALL_CACHES => {
                if cx.euid() != 0 {
                    return Err(Errno::EPERM);
                }
                Ok(table.lock().purge_all_with(pmm_free_frame))
            }
            ASHMEM_SET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let len = cx.copy_cstr_from_user(arg, &mut buf)?;
                table
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Name(&buf[..len]))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_NAME => {
                if arg == 0 {
                    return Err(Errno::EFAULT);
                }
                let mut buf = [0u8; ASHMEM_NAME_LEN];
                let ret = table
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::NameOut(&mut buf))
                    .map_err(ashmem_to_errno)?;
                cx.copy_to_user(arg, &buf)?;
                Ok(ret as usize)
            }
            ASHMEM_SET_SIZE => {
                // Android passes size by value in `arg`, not as a pointer.
                table
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Size(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_SIZE => table
                .lock()
                .ioctl(id, cmd, &mut AshmemIoctlArg::None)
                .map(|v| v as usize)
                .map_err(ashmem_to_errno),
            ASHMEM_SET_PROT_MASK => {
                // Android passes protection mask by value in `arg`, not as a pointer.
                table
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::ProtMask(arg))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            ASHMEM_GET_PROT_MASK => table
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
                    cx.read_pin_from_user(arg)?
                };
                table
                    .lock()
                    .ioctl(id, cmd, &mut AshmemIoctlArg::Pin(pin))
                    .map(|v| v as usize)
                    .map_err(ashmem_to_errno)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    fn mmap(
        &self,
        _file: &File<C>,
        cx: &mut C,
        request: &MmapRequest<C::PageFlags>,
        vma: &mut VmArea,
    ) -> Result<(), Errno> {
        let page_size = PAGE_SIZE as usize;
        let num_pages = (request.len as usize) / page_size;
        let mut ashmem = cx.ashmem_table().lock();
        let entry = ashmem.get_mut(self.id).ok_or(Errno::EBADF)?;
        let region_size = entry.region.size();
        if region_size == 0 {
            return Err(Errno::EINVAL);
        }
        let page_aligned_size = align_up(region_size as u64, PAGE_SIZE);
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
        let start_page = request.offset / page_size;
        for p in 0..num_pages {
            let page_va = (request.va as usize) + p * page_size;
            let page_idx = start_page + p;
            let shared_pa = entry
                .ensure_page(page_idx, pmm_alloc_frame_reclaim, |pa| cx.zero_phys_page(pa))
                .map_err(ashmem_to_errno)? as usize;
            cx.map_shared_page(page_va, shared_pa, &request.flags)?;
        }
        entry.inc_map();
        cx.finish_shared_map(&request.flags);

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
        _file: &File<C>,
        cx: &mut C,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        stat.st_ino = 6000 + self.id as u64;
        stat.st_mode = 0o020_666; // S_IFCHR | 0666
        stat.st_rdev = cx.ashmem_rdev();
        stat.st_size = cx
            .ashmem_table()
            .lock()
            .get(self.id)
            .ok_or(Errno::EBADF)?
            .region
            .size() as i64;
        Ok(())
    }

    fn security(
        &self,
        _file: &File<C>,
        cx: &mut C,
    ) -> Result<Option<(u32, &'static str)>, Errno> {
        cx.path_security("/dev/ashmem", false)
    }

    fn release(&self, _file: &File<C>, cx: &mut C, _put: &mut Vec<Arc<File<C>>>) {
        let _ = cx.ashmem_table().lock().close_with(self.id, pmm_free_frame);
    }
}
