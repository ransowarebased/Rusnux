use super::file_table::{alloc_file, File, FileRef};
use super::read_write::{generic_file_llseek, read_to_user, write_from_user};
use super::selinux_hooks::MEMFD_OBJECT;
use super::{KernelSyscallRuntime, FD_CLOEXEC, MAX_MEMFDS, MAX_MEMFD_SIZE};
use crate::fs::{FileOperations, MmapRequest};
use crate::mm::vmm::VmArea;
use alloc::vec::Vec;
use crate::global::Global;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;

pub(crate) static MEMFDS: Global<MemfdTable> = Global::new(MemfdTable::new);

struct MemfdEntry {
    data: Vec<u8>,
}

pub(crate) struct MemfdTable {
    slots: Vec<Option<MemfdEntry>>,
}

impl MemfdTable {
    pub(crate) fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_MEMFDS);
        for _ in 0..MAX_MEMFDS {
            slots.push(None);
        }
        Self { slots }
    }

    pub(crate) fn create(&mut self) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(MemfdEntry { data: Vec::new() });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    pub(super) fn close(&mut self, id: usize) {
        if let Some(slot) = self.slots.get_mut(id) {
            *slot = None;
        }
    }

    pub(crate) fn size(&self, id: usize) -> Result<usize, Errno> {
        match self.slots.get(id) {
            Some(Some(m)) => Ok(m.data.len()),
            _ => Err(Errno::EBADF),
        }
    }

    pub(crate) fn truncate(&mut self, id: usize, new_len: usize) -> Result<(), Errno> {
        if new_len > MAX_MEMFD_SIZE {
            return Err(Errno::EINVAL);
        }
        let Some(Some(m)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        m.data.resize(new_len, 0);
        Ok(())
    }

    pub(crate) fn read(&self, id: usize, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
        let Some(Some(m)) = self.slots.get(id) else {
            return Err(Errno::EBADF);
        };
        if offset >= m.data.len() {
            return Ok(0);
        }
        let n = out.len().min(m.data.len() - offset);
        out[..n].copy_from_slice(&m.data[offset..offset + n]);
        Ok(n)
    }

    pub(crate) fn write(&mut self, id: usize, offset: usize, data: &[u8]) -> Result<usize, Errno> {
        let Some(Some(m)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        let end = offset.checked_add(data.len()).ok_or(Errno::EFBIG)?;
        if end > MAX_MEMFD_SIZE {
            return Err(Errno::ENOSPC);
        }
        if end > m.data.len() {
            m.data.resize(end, 0);
        }
        m.data[offset..end].copy_from_slice(data);
        Ok(data.len())
    }
}

pub(super) fn sys_memfd_create(
    rt: &mut KernelSyscallRuntime,
    name: usize,
    flags: u32,
) -> Result<usize, Errno> {
    let _name = rt.read_cstr(name, 249)?;
    let fd_flags = if (flags & 1) != 0 { FD_CLOEXEC } else { 0 };
    let id = MEMFDS.lock().create()?;
    rt.label_memfd(id);
    let file = alloc_file(MemfdFile(id), None, 0);
    rt.fd_install(file, fd_flags).map(|fd| fd as usize)
}

/// The open file of memfd `0`.
struct MemfdFile(usize);

impl FileOperations<KernelSyscallRuntime> for MemfdFile {
    fn read(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        read_to_user(buf, count, false, |chunk| self.read_iter(file, rt, chunk))
    }

    fn write(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        write_from_user(buf, count, |chunk| self.write_iter(file, rt, chunk))
    }

    fn read_iter(&self, file: &File, _rt: &mut KernelSyscallRuntime, out: &mut [u8]) -> Result<usize, Errno> {
        let n = crate::memfd::MEMFDS.lock().read(self.0, file.pos() as usize, out)?;
        file.advance(n);
        Ok(n)
    }

    fn write_iter(&self, file: &File, _rt: &mut KernelSyscallRuntime, data: &[u8]) -> Result<usize, Errno> {
        let n = crate::memfd::MEMFDS.lock().write(self.0, file.pos() as usize, data)?;
        file.advance(n);
        Ok(n)
    }

    fn pread(&self, _file: &File, _rt: &mut KernelSyscallRuntime, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
        crate::memfd::MEMFDS.lock().read(self.0, pos as usize, out)
    }

    fn pwrite(&self, _file: &File, _rt: &mut KernelSyscallRuntime, pos: u64, data: &[u8]) -> Result<usize, Errno> {
        crate::memfd::MEMFDS.lock().write(self.0, pos as usize, data)
    }

    fn llseek(&self, file: &File, _rt: &mut KernelSyscallRuntime, offset: isize, whence: i32) -> Result<usize, Errno> {
        generic_file_llseek(file, offset, whence, || Ok(crate::memfd::MEMFDS.lock().size(self.0)? as isize))
    }

    fn bytes_available(&self, file: &File, _rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
        let size = crate::memfd::MEMFDS.lock().size(self.0).unwrap_or(0);
        Ok(size.saturating_sub(file.pos() as usize))
    }

    fn mmap(&self, file: &File, rt: &mut KernelSyscallRuntime, request: &MmapRequest, vma: &mut VmArea) -> Result<(), Errno> {
        rt.generic_file_mmap(file, request, vma)
    }

    fn getattr(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        stat.st_ino = 3000 + self.0 as u64;
        stat.st_mode = 0o100_600; // S_IFREG | 0600
        stat.st_size = crate::memfd::MEMFDS.lock().size(self.0)? as i64;
        Ok(())
    }

    fn setsize(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _fd: i32, length: usize) -> Result<(), Errno> {
        crate::memfd::MEMFDS.lock().truncate(self.0, length)
    }

    fn fallocate(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _fd: i32, _mode: i32, offset: u64, len: u64) -> Result<(), Errno> {
        let end = (offset as usize)
            .checked_add(len as usize)
            .ok_or(Errno::EFBIG)?;
        if end > crate::memfd::MEMFDS.lock().size(self.0)? {
            crate::memfd::MEMFDS.lock().truncate(self.0, end)?;
        }
        Ok(())
    }

    fn security(&self, _file: &File, rt: &mut KernelSyscallRuntime) -> Result<Option<(u32, &'static str)>, Errno> {
        let object = rt.object_security((MEMFD_OBJECT, self.0));
        Ok(Some((object.sid, object.class)))
    }

    fn release(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _put: &mut Vec<FileRef>) {
        crate::memfd::MEMFDS.lock().close(self.0);
    }
}
