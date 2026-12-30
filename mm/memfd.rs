//! Anonymous memory files (`memfd_create(2)`).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_lib::global::Global;
use rusnux_linux::fs::{File, FileContext, FileOperations, MmapRequest};
use rusnux_uapi::asm_generic::fcntl::FD_CLOEXEC;
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Stat;

/// Maximum number of concurrent anonymous `memfd` objects.
pub const MAX_MEMFDS: usize = 8;
/// Maximum byte size of a single `memfd` object (1 MiB).
pub const MAX_MEMFD_SIZE: usize = 1024 * 1024;

/// Global table of anonymous `memfd` objects.
pub static MEMFDS: Global<MemfdTable> = Global::new(MemfdTable::new);

struct MemfdEntry {
    data: Vec<u8>,
}

/// Fixed-slot table storing anonymous `memfd` backing buffers.
pub struct MemfdTable {
    slots: Vec<Option<MemfdEntry>>,
}

impl MemfdTable {
    /// Creates an empty table with [`MAX_MEMFDS`] slots.
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_MEMFDS);
        for _ in 0..MAX_MEMFDS {
            slots.push(None);
        }
        Self { slots }
    }

    /// Allocates a new empty `memfd` slot and returns its ID.
    pub fn create(&mut self) -> Result<usize, Errno> {
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(MemfdEntry { data: Vec::new() });
                return Ok(i);
            }
        }
        Err(Errno::EMFILE)
    }

    /// Releases slot `id`.
    pub fn close(&mut self, id: usize) {
        if let Some(slot) = self.slots.get_mut(id) {
            *slot = None;
        }
    }

    /// Returns the current logical size of slot `id`.
    pub fn size(&self, id: usize) -> Result<usize, Errno> {
        match self.slots.get(id) {
            Some(Some(m)) => Ok(m.data.len()),
            _ => Err(Errno::EBADF),
        }
    }

    /// Resizes slot `id` to `new_len` bytes, zero-filling when growing.
    pub fn truncate(&mut self, id: usize, new_len: usize) -> Result<(), Errno> {
        if new_len > MAX_MEMFD_SIZE {
            return Err(Errno::EINVAL);
        }
        let Some(Some(m)) = self.slots.get_mut(id) else {
            return Err(Errno::EBADF);
        };
        m.data.resize(new_len, 0);
        Ok(())
    }

    /// Reads bytes starting at `offset` from slot `id` into `out`.
    pub fn read(&self, id: usize, offset: usize, out: &mut [u8]) -> Result<usize, Errno> {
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

    /// Writes `data` starting at `offset` into slot `id`, extending if needed.
    pub fn write(&mut self, id: usize, offset: usize, data: &[u8]) -> Result<usize, Errno> {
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

impl Default for MemfdTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Kernel operations required by [`sys_memfd_create`] and [`MemfdFile`].
pub trait MemfdHost: FileContext {
    /// Reads a NUL-terminated C string from user memory.
    fn read_cstr(&self, ptr: usize, max_len: usize) -> Result<String, Errno>;
    /// Labels the newly created memfd slot `id` in the security subsystem.
    fn label_memfd(&mut self, id: usize);
    /// Returns the SELinux `(sid, class)` of memfd slot `id`.
    fn memfd_security(&self, id: usize) -> (u32, &'static str);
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
    /// Maps a file-backed range into the calling process address space.
    fn generic_file_mmap(
        &mut self,
        file: &File<Self>,
        request: &MmapRequest<Self::PageFlags>,
        vma: &mut Self::VmArea,
    ) -> Result<(), Errno>;
}

/// Implements `memfd_create(2)`.
pub fn sys_memfd_create<C: MemfdHost>(
    cx: &mut C,
    name: usize,
    flags: u32,
) -> Result<usize, Errno> {
    let _name = cx.read_cstr(name, 249)?;
    let fd_flags = if (flags & 1) != 0 { FD_CLOEXEC as i32 } else { 0 };
    let id = MEMFDS.lock().create()?;
    cx.label_memfd(id);
    let file = Arc::new(File::new(Box::new(MemfdFile(id)), None, 0));
    cx.fd_install(file, fd_flags).map(|fd| fd as usize)
}

/// The open file of memfd `0`.
struct MemfdFile(usize);

impl<C: MemfdHost> FileOperations<C> for MemfdFile {
    fn read(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        cx.read_to_user(buf, count, |cx, chunk| self.read_iter(file, cx, chunk))
    }

    fn write(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
        cx.write_from_user(buf, count, |cx, chunk| self.write_iter(file, cx, chunk))
    }

    fn read_iter(&self, file: &File<C>, _cx: &mut C, out: &mut [u8]) -> Result<usize, Errno> {
        let n = MEMFDS.lock().read(self.0, file.pos() as usize, out)?;
        file.advance(n);
        Ok(n)
    }

    fn write_iter(&self, file: &File<C>, _cx: &mut C, data: &[u8]) -> Result<usize, Errno> {
        let n = MEMFDS.lock().write(self.0, file.pos() as usize, data)?;
        file.advance(n);
        Ok(n)
    }

    fn pread(&self, _file: &File<C>, _cx: &mut C, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
        MEMFDS.lock().read(self.0, pos as usize, out)
    }

    fn pwrite(&self, _file: &File<C>, _cx: &mut C, pos: u64, data: &[u8]) -> Result<usize, Errno> {
        MEMFDS.lock().write(self.0, pos as usize, data)
    }

    fn llseek(
        &self,
        file: &File<C>,
        cx: &mut C,
        offset: isize,
        whence: i32,
    ) -> Result<usize, Errno> {
        cx.generic_file_llseek(file, offset, whence, |_cx| Ok(MEMFDS.lock().size(self.0)? as isize))
    }

    fn bytes_available(&self, file: &File<C>, _cx: &mut C) -> Result<usize, Errno> {
        let size = MEMFDS.lock().size(self.0).unwrap_or(0);
        Ok(size.saturating_sub(file.pos() as usize))
    }

    fn mmap(
        &self,
        file: &File<C>,
        cx: &mut C,
        request: &MmapRequest<C::PageFlags>,
        vma: &mut C::VmArea,
    ) -> Result<(), Errno> {
        cx.generic_file_mmap(file, request, vma)
    }

    fn getattr(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _fd: i32,
        stat: &mut Stat,
    ) -> Result<(), Errno> {
        stat.st_ino = 3000 + self.0 as u64;
        stat.st_mode = 0o100_600; // S_IFREG | 0600
        stat.st_size = MEMFDS.lock().size(self.0)? as i64;
        Ok(())
    }

    fn setsize(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _fd: i32,
        length: usize,
    ) -> Result<(), Errno> {
        MEMFDS.lock().truncate(self.0, length)
    }

    fn fallocate(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _fd: i32,
        _mode: i32,
        offset: u64,
        len: u64,
    ) -> Result<(), Errno> {
        let end = (offset as usize)
            .checked_add(len as usize)
            .ok_or(Errno::EFBIG)?;
        if end > MEMFDS.lock().size(self.0)? {
            MEMFDS.lock().truncate(self.0, end)?;
        }
        Ok(())
    }

    fn security(
        &self,
        _file: &File<C>,
        cx: &mut C,
    ) -> Result<Option<(u32, &'static str)>, Errno> {
        Ok(Some(cx.memfd_security(self.0)))
    }

    fn release(&self, _file: &File<C>, _cx: &mut C, _put: &mut Vec<Arc<File<C>>>) {
        MEMFDS.lock().close(self.0);
    }
}
